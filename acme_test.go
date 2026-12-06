package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIssueACMECertificateMockServer(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock ACME CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var issuedCertPEM []byte
	var challengeVerified bool
	var baseURL string
	const testToken = "mock-http01-token-xyz"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := ln.Addr().String()
	_ = ln.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-123")
		switch r.URL.Path {
		case "/directory":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   baseURL + "/new-nonce",
				"newAccount": baseURL + "/new-account",
				"newOrder":   baseURL + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.Header().Set("Location", baseURL+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case "/new-order":
			w.Header().Set("Location", baseURL+"/order/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"authorizations": []string{baseURL + "/authz/1"},
				"finalize":       baseURL + "/finalize/1",
			})
		case "/authz/1":
			mu.Lock()
			st := "pending"
			if challengeVerified {
				st = "valid"
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": st,
				"challenges": []map[string]any{
					{
						"type":   "http-01",
						"url":    baseURL + "/chal/1",
						"status": st,
						"token":  testToken,
					},
				},
			})
		case "/chal/1":
			resp, err := http.Get(fmt.Sprintf("http://%s/.well-known/acme-challenge/%s", listenAddr, testToken))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), testToken+".") {
				http.Error(w, "invalid challenge response", http.StatusBadRequest)
				return
			}
			mu.Lock()
			challengeVerified = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case "/finalize/1":
			var jws struct {
				Payload string `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&jws)
			rawPayload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var fin struct {
				CSR string `json:"csr"`
			}
			_ = json.Unmarshal(rawPayload, &fin)
			csrDER, err := base64.RawURLEncoding.DecodeString(fin.CSR)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(99),
				Subject:      csr.Subject,
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			var pemBuf bytes.Buffer
			_ = pem.Encode(&pemBuf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			_ = pem.Encode(&pemBuf, &pem.Block{Type: "CERTIFICATE", Bytes: caDER})
			mu.Lock()
			issuedCertPEM = pemBuf.Bytes()
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "valid",
				"certificate": baseURL + "/cert/1",
			})
		case "/cert/1":
			mu.Lock()
			data := issuedCertPEM
			mu.Unlock()
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	baseURL = srv.URL

	outDir := filepath.Join(t.TempDir(), "test.example.org")
	var out bytes.Buffer
	fullchain, privkey, err := issueACMECertificate(context.Background(), acmeIssueOptions{
		Domain:       "test.example.org",
		OutDir:       outDir,
		HTTPListen:   listenAddr,
		DirectoryURL: baseURL + "/directory",
		HTTPClient:   srv.Client(),
	}, &out)
	if err != nil {
		t.Fatalf("issueACMECertificate failed: %v", err)
	}
	if !strings.Contains(out.String(), "Issued TLS certificate for test.example.org") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	rem, err := checkCertRemaining(fullchain)
	if err != nil {
		t.Fatalf("checkCertRemaining failed: %v", err)
	}
	if rem < 80*24*time.Hour {
		t.Fatalf("expected ~90d validity, got %v", rem)
	}
	pair, err := tls.LoadX509KeyPair(fullchain, privkey)
	if err != nil || len(pair.Certificate) < 2 {
		t.Fatalf("expected fullchain + privkey keypair, err=%v certs=%d", err, len(pair.Certificate))
	}
}
