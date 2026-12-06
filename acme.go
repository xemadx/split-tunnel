package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	letsEncryptProdDir    = "https://acme-v02.api.letsencrypt.org/directory"
	letsEncryptStagingDir = "https://acme-staging-v02.api.letsencrypt.org/directory"
	defaultACMECertRoot   = "/etc/ssl/split-tunnel"
	defaultRenewDays      = 30
)

type acmeDirectory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

type acmeECJWK struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type acmeProtected struct {
	Alg   string     `json:"alg"`
	JWK   *acmeECJWK `json:"jwk,omitempty"`
	KID   string     `json:"kid,omitempty"`
	Nonce string     `json:"nonce"`
	URL   string     `json:"url"`
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeOrderResp struct {
	Status         string           `json:"status"`
	Identifiers    []acmeIdentifier `json:"identifiers"`
	Authorizations []string         `json:"authorizations"`
	Finalize       string           `json:"finalize"`
	Certificate    string           `json:"certificate"`
	Error          *acmeProblem     `json:"error"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Status string       `json:"status"`
	Token  string       `json:"token"`
	Error  *acmeProblem `json:"error"`
}

type acmeAuthzResp struct {
	Status     string          `json:"status"`
	Identifier acmeIdentifier  `json:"identifier"`
	Challenges []acmeChallenge `json:"challenges"`
}

type acmeClient struct {
	httpClient *http.Client
	dirURL     string
	dir        acmeDirectory
	acctKey    *ecdsa.PrivateKey
	kid        string
	nonce      string
	jwk        acmeECJWK
	thumbprint string
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func loadOrCreateECDSAKey(path string) (*ecdsa.PrivateKey, error) {
	if raw, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(raw)
		if block != nil {
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return k, nil
			}
			if pk, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if k, ok := pk.(*ecdsa.PrivateKey); ok {
					return k, nil
				}
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			der, err := x509.MarshalPKCS8PrivateKey(k)
			if err == nil {
				pemData := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
				_ = saveAtomic(path, pemData, 0o600)
			}
		}
	}
	return k, nil
}

func newACMEClient(httpClient *http.Client, dirURL string, acctKey *ecdsa.PrivateKey) *acmeClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	xBytes := acctKey.X.FillBytes(make([]byte, 32))
	yBytes := acctKey.Y.FillBytes(make([]byte, 32))
	jwk := acmeECJWK{
		Crv: "P-256",
		Kty: "EC",
		X:   b64url(xBytes),
		Y:   b64url(yBytes),
	}
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, jwk.X, jwk.Y)
	sum := sha256.Sum256([]byte(canonical))
	return &acmeClient{
		httpClient: httpClient,
		dirURL:     dirURL,
		acctKey:    acctKey,
		jwk:        jwk,
		thumbprint: b64url(sum[:]),
	}
}

func (c *acmeClient) fetchDirectory(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.dirURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("ACME directory request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ACME directory HTTP %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&c.dir); err != nil {
		return fmt.Errorf("decode ACME directory: %w", err)
	}
	if c.dir.NewNonce == "" || c.dir.NewAccount == "" || c.dir.NewOrder == "" {
		return fmt.Errorf("incomplete ACME directory")
	}
	return nil
}

func (c *acmeClient) ensureNonce(ctx context.Context) error {
	if c.nonce != "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.dir.NewNonce, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("ACME newNonce failed: %w", err)
	}
	_ = resp.Body.Close()
	n := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
	if n == "" {
		return fmt.Errorf("ACME newNonce returned empty Replay-Nonce")
	}
	c.nonce = n
	return nil
}

func (c *acmeClient) postJWS(ctx context.Context, targetURL string, payload any, useJWK bool) (int, http.Header, []byte, error) {
	var payloadB64 string
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, err
		}
		payloadB64 = b64url(raw)
	}

	for attempt := 0; attempt < 4; attempt++ {
		if err := c.ensureNonce(ctx); err != nil {
			return 0, nil, nil, err
		}
		nonce := c.nonce
		c.nonce = ""

		prot := acmeProtected{
			Alg:   "ES256",
			Nonce: nonce,
			URL:   targetURL,
		}
		if useJWK {
			prot.JWK = &c.jwk
		} else {
			prot.KID = c.kid
		}
		protBytes, err := json.Marshal(prot)
		if err != nil {
			return 0, nil, nil, err
		}
		protB64 := b64url(protBytes)
		signingInput := protB64 + "." + payloadB64
		digest := sha256.Sum256([]byte(signingInput))

		r, s, err := ecdsa.Sign(rand.Reader, c.acctKey, digest[:])
		if err != nil {
			return 0, nil, nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])

		env := struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}{
			Protected: protB64,
			Payload:   payloadB64,
			Signature: b64url(sig),
		}
		body, err := json.Marshal(env)
		if err != nil {
			return 0, nil, nil, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return 0, nil, nil, readErr
		}
		if next := strings.TrimSpace(resp.Header.Get("Replay-Nonce")); next != "" {
			c.nonce = next
		}
		if resp.StatusCode == http.StatusBadRequest {
			var prob acmeProblem
			if json.Unmarshal(respBody, &prob) == nil && strings.HasSuffix(prob.Type, ":badNonce") {
				continue
			}
		}
		return resp.StatusCode, resp.Header, respBody, nil
	}
	return 0, nil, nil, fmt.Errorf("ACME request failed after badNonce retries")
}

func formatACMEError(prefix string, status int, body []byte) error {
	var prob acmeProblem
	if json.Unmarshal(body, &prob) == nil && (prob.Detail != "" || prob.Type != "") {
		return fmt.Errorf("%s (%d %s): %s", prefix, status, prob.Type, prob.Detail)
	}
	return fmt.Errorf("%s (HTTP %d): %s", prefix, status, strings.TrimSpace(string(body)))
}

func (c *acmeClient) registerAccount(ctx context.Context, email string) error {
	payload := map[string]any{
		"termsOfServiceAgreed": true,
	}
	if strings.TrimSpace(email) != "" {
		payload["contact"] = []string{"mailto:" + strings.TrimSpace(email)}
	}
	code, hdr, body, err := c.postJWS(ctx, c.dir.NewAccount, payload, true)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return formatACMEError("ACME account registration failed", code, body)
	}
	loc := strings.TrimSpace(hdr.Get("Location"))
	if loc == "" {
		return fmt.Errorf("ACME account registration returned empty Location")
	}
	c.kid = loc
	return nil
}

type challengeServer struct {
	mu     sync.RWMutex
	tokens map[string]string
	srv    *http.Server
}

func startChallengeServer(listenAddr string) (*challengeServer, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("cannot bind %s for HTTP-01 verification (stop nginx/apache/caddy or use custom cert): %w", listenAddr, err)
	}
	cs := &challengeServer{
		tokens: make(map[string]string),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/.well-known/acme-challenge/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		tok := strings.TrimPrefix(r.URL.Path, prefix)
		cs.mu.RLock()
		auth := cs.tokens[tok]
		cs.mu.RUnlock()
		if auth == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, auth)
	})
	cs.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = cs.srv.Serve(ln) }()
	return cs, nil
}

func (cs *challengeServer) set(token, keyAuth string) {
	cs.mu.Lock()
	cs.tokens[token] = keyAuth
	cs.mu.Unlock()
}

func (cs *challengeServer) close() {
	if cs != nil && cs.srv != nil {
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = cs.srv.Shutdown(shCtx)
	}
}

func issueACMECertificate(ctx context.Context, cfg acmeIssueOptions, out io.Writer) (string, string, error) {
	domain := strings.TrimSpace(strings.TrimSuffix(cfg.Domain, "."))
	if !hostOK(domain) {
		return "", "", fmt.Errorf("invalid domain %q", cfg.Domain)
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return "", "", fmt.Errorf("Let's Encrypt HTTP-01 requires a domain name pointing to this server, not a raw IP (%s)", domain)
	}
	if cfg.OutDir == "" {
		cfg.OutDir = filepath.Join(defaultACMECertRoot, domain)
	}
	if cfg.HTTPListen == "" {
		cfg.HTTPListen = ":80"
	}
	if cfg.DirectoryURL == "" {
		if cfg.Staging {
			cfg.DirectoryURL = letsEncryptStagingDir
		} else {
			cfg.DirectoryURL = letsEncryptProdDir
		}
	}

	// Start the temporary :80 challenge listener before calling Let's Encrypt so busy port 80 fails fast.
	cs, err := startChallengeServer(cfg.HTTPListen)
	if err != nil {
		return "", "", err
	}
	defer cs.close()

	acctKeyPath := filepath.Join(filepath.Dir(cfg.OutDir), "acme-account.key")
	acctKey, err := loadOrCreateECDSAKey(acctKeyPath)
	if err != nil {
		return "", "", fmt.Errorf("ACME account key: %w", err)
	}

	client := newACMEClient(cfg.HTTPClient, cfg.DirectoryURL, acctKey)
	if err := client.fetchDirectory(ctx); err != nil {
		return "", "", err
	}
	if err := client.registerAccount(ctx, cfg.Email); err != nil {
		return "", "", err
	}

	// Create order
	orderPayload := map[string]any{
		"identifiers": []acmeIdentifier{{Type: "dns", Value: domain}},
	}
	code, hdr, body, err := client.postJWS(ctx, client.dir.NewOrder, orderPayload, false)
	if err != nil {
		return "", "", err
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return "", "", formatACMEError("ACME newOrder failed", code, body)
	}
	orderURL := strings.TrimSpace(hdr.Get("Location"))
	var order acmeOrderResp
	if err := json.Unmarshal(body, &order); err != nil {
		return "", "", fmt.Errorf("decode ACME order: %w", err)
	}

	for _, authzURL := range order.Authorizations {
		aCode, _, aBody, err := client.postJWS(ctx, authzURL, nil, false)
		if err != nil {
			return "", "", err
		}
		if aCode != http.StatusOK {
			return "", "", formatACMEError("ACME authz fetch failed", aCode, aBody)
		}
		var authz acmeAuthzResp
		if err := json.Unmarshal(aBody, &authz); err != nil {
			return "", "", fmt.Errorf("decode ACME authz: %w", err)
		}
		if authz.Status == "valid" {
			continue
		}
		var httpChal *acmeChallenge
		for i := range authz.Challenges {
			if authz.Challenges[i].Type == "http-01" {
				httpChal = &authz.Challenges[i]
				break
			}
		}
		if httpChal == nil {
			return "", "", fmt.Errorf("ACME server offered no http-01 challenge for %s", domain)
		}
		keyAuth := httpChal.Token + "." + client.thumbprint
		cs.set(httpChal.Token, keyAuth)

		cCode, _, cBody, err := client.postJWS(ctx, httpChal.URL, struct{}{}, false)
		if err != nil {
			return "", "", err
		}
		if cCode != http.StatusOK && cCode != http.StatusAccepted {
			return "", "", formatACMEError("ACME challenge trigger failed", cCode, cBody)
		}

		// Poll authorization until valid or invalid
		deadline := time.Now().Add(60 * time.Second)
		for {
			if ctx.Err() != nil {
				return "", "", ctx.Err()
			}
			pCode, _, pBody, err := client.postJWS(ctx, authzURL, nil, false)
			if err != nil {
				return "", "", err
			}
			if pCode != http.StatusOK {
				return "", "", formatACMEError("ACME authz poll failed", pCode, pBody)
			}
			var cur acmeAuthzResp
			if err := json.Unmarshal(pBody, &cur); err != nil {
				return "", "", err
			}
			if cur.Status == "valid" {
				break
			}
			if cur.Status == "invalid" {
				detail := "challenge failed"
				for _, ch := range cur.Challenges {
					if ch.Type == "http-01" && ch.Error != nil && ch.Error.Detail != "" {
						detail = ch.Error.Detail
						break
					}
				}
				return "", "", fmt.Errorf("HTTP-01 validation failed for %s (ensure DNS A/AAAA points to this server and port 80 is reachable): %s", domain, detail)
			}
			if time.Now().After(deadline) {
				return "", "", fmt.Errorf("timed out waiting for Let's Encrypt validation for %s", domain)
			}
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(1500 * time.Millisecond):
			}
		}
	}

	// Generate leaf ECDSA P-256 key and CSR
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, leafKey)
	if err != nil {
		return "", "", err
	}

	fCode, _, fBody, err := client.postJWS(ctx, order.Finalize, map[string]string{
		"csr": b64url(csrDER),
	}, false)
	if err != nil {
		return "", "", err
	}
	if fCode != http.StatusOK && fCode != http.StatusCreated {
		return "", "", formatACMEError("ACME finalize failed", fCode, fBody)
	}
	if err := json.Unmarshal(fBody, &order); err != nil {
		return "", "", err
	}

	deadline := time.Now().Add(60 * time.Second)
	for order.Status != "valid" || order.Certificate == "" {
		if order.Status == "invalid" {
			if order.Error != nil && order.Error.Detail != "" {
				return "", "", fmt.Errorf("ACME order invalid: %s", order.Error.Detail)
			}
			return "", "", fmt.Errorf("ACME order became invalid")
		}
		if orderURL == "" {
			break
		}
		if time.Now().After(deadline) {
			return "", "", fmt.Errorf("timed out waiting for certificate issuance")
		}
		select {
		case <-ctx.Done():
			return "", "", ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
		oCode, _, oBody, err := client.postJWS(ctx, orderURL, nil, false)
		if err != nil {
			return "", "", err
		}
		if oCode != http.StatusOK {
			return "", "", formatACMEError("ACME order poll failed", oCode, oBody)
		}
		if err := json.Unmarshal(oBody, &order); err != nil {
			return "", "", err
		}
	}

	certCode, _, certPEM, err := client.postJWS(ctx, order.Certificate, nil, false)
	if err != nil {
		return "", "", err
	}
	if certCode != http.StatusOK {
		return "", "", formatACMEError("ACME certificate download failed", certCode, certPEM)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", "", fmt.Errorf("downloaded certificate is not valid PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", fmt.Errorf("parse issued certificate: %w", err)
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return "", "", fmt.Errorf("issued certificate does not match %s: %w", domain, err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return "", "", err
	}
	fullchainPath := filepath.Join(cfg.OutDir, "fullchain.pem")
	privkeyPath := filepath.Join(cfg.OutDir, "privkey.pem")

	if err := saveAtomic(fullchainPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := saveAtomic(privkeyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}

	_, _ = fmt.Fprintf(out, "Issued TLS certificate for %s (valid until %s)\n  fullchain: %s\n  privkey:   %s\n",
		domain, leaf.NotAfter.UTC().Format("2006-01-02"), fullchainPath, privkeyPath)
	return fullchainPath, privkeyPath, nil
}

func checkCertRemaining(certPath string) (time.Duration, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return 0, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return 0, errors.New("invalid PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, err
	}
	rem := time.Until(cert.NotAfter)
	return rem, nil
}

type acmeIssueOptions struct {
	Domain       string
	OutDir       string
	HTTPListen   string
	DirectoryURL string
	Email        string
	Staging      bool
	HTTPClient   *http.Client
}

func runCertCmd(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("use: split-tunnel cert issue|renew|check")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "issue":
		fs := flag.NewFlagSet("cert issue", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		domain := fs.String("domain", "", "domain name for certificate")
		outDir := fs.String("out", "", "output directory (default /etc/ssl/split-tunnel/<domain>)")
		httpAddr := fs.String("http", ":80", "HTTP-01 challenge listen address")
		dirURL := fs.String("directory", strings.TrimSpace(os.Getenv("CP_ACME_DIR")), "ACME directory URL")
		email := fs.String("email", "", "optional contact email")
		staging := fs.Bool("staging", false, "use Let's Encrypt staging directory")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		_, _, err := issueACMECertificate(ctx, acmeIssueOptions{
			Domain:       *domain,
			OutDir:       *outDir,
			HTTPListen:   *httpAddr,
			DirectoryURL: *dirURL,
			Email:        *email,
			Staging:      *staging,
		}, out)
		return err

	case "check":
		fs := flag.NewFlagSet("cert check", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		certPath := fs.String("cert", "", "path to fullchain.pem")
		days := fs.Int("days", defaultRenewDays, "minimum remaining validity in days")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *certPath == "" {
			return fmt.Errorf("missing -cert path")
		}
		rem, err := checkCertRemaining(*certPath)
		if err != nil {
			return err
		}
		minRem := time.Duration(*days) * 24 * time.Hour
		if rem < minRem {
			return fmt.Errorf("certificate expires in %.1f days (< %d days)", rem.Hours()/24, *days)
		}
		_, _ = fmt.Fprintf(out, "OK: %.1f days remaining\n", rem.Hours()/24)
		return nil

	case "renew":
		fs := flag.NewFlagSet("cert renew", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		domain := fs.String("domain", "", "domain name to renew")
		outDir := fs.String("out", "", "certificate directory")
		httpAddr := fs.String("http", ":80", "HTTP-01 listen address")
		days := fs.Int("days", defaultRenewDays, "renew when fewer than this many days remain")
		staging := fs.Bool("staging", false, "use Let's Encrypt staging directory")
		dirURL := fs.String("directory", strings.TrimSpace(os.Getenv("CP_ACME_DIR")), "ACME directory URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		d := strings.TrimSpace(*domain)
		if d == "" {
			return fmt.Errorf("missing -domain")
		}
		targetDir := *outDir
		if targetDir == "" {
			targetDir = filepath.Join(defaultACMECertRoot, d)
		}
		certFile := filepath.Join(targetDir, "fullchain.pem")
		if rem, err := checkCertRemaining(certFile); err == nil && rem >= time.Duration(*days)*24*time.Hour {
			_, _ = fmt.Fprintf(out, "Certificate for %s still valid (%.1f days left); skipping renewal.\n", d, rem.Hours()/24)
			return nil
		}
		_, _, err := issueACMECertificate(ctx, acmeIssueOptions{
			Domain:       d,
			OutDir:       targetDir,
			HTTPListen:   *httpAddr,
			DirectoryURL: *dirURL,
			Staging:      *staging,
		}, out)
		return err

	default:
		return fmt.Errorf("unknown cert action %q; use issue, renew, or check", sub)
	}
}
