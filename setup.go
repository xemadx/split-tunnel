package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func encodeCertAndKey(der []byte, key *ecdsa.PrivateKey) (certPEM []byte, keyPEM []byte, err error) {
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	return certPEM, keyPEM, nil
}

type linkBundle struct {
	caPEM         []byte
	uploadCertPEM []byte
	uploadKeyPEM  []byte
	exitCertPEM   []byte
	exitKeyPEM    []byte
}

// issuePairCerts creates an ECDSA P-256 internal CA and 2-year mTLS certificates for upload and exit nodes.
func issuePairCerts(backhaulHost string) (*linkBundle, error) {
	now := time.Now().UTC()
	notBefore := now.Add(-1 * time.Hour)
	caNotAfter := now.AddDate(2, 0, 0)
	leafNotAfter := now.AddDate(2, 0, 0)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caSerial, err := randSerial()
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "Split Tunnel private link"},
		NotBefore:             notBefore,
		NotAfter:              caNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	issueLeaf := func(cn string, eku []x509.ExtKeyUsage, dnsNames []string, ips []net.IP) ([]byte, []byte, error) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		serial, err := randSerial()
		if err != nil {
			return nil, nil, err
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             notBefore,
			NotAfter:              leafNotAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           eku,
			BasicConstraintsValid: true,
			DNSNames:              dnsNames,
			IPAddresses:           ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			return nil, nil, err
		}
		return encodeCertAndKey(der, k)
	}

	exitDNS := []string{"cp-exit.internal"}
	var exitIPs []net.IP
	if ip := net.ParseIP(backhaulHost); ip != nil {
		exitIPs = append(exitIPs, ip)
	} else if backhaulHost != "" {
		exitDNS = append(exitDNS, backhaulHost)
	}

	exitCert, exitKey, err := issueLeaf(
		"cp-exit.internal",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		exitDNS,
		exitIPs,
	)
	if err != nil {
		return nil, err
	}
	upCert, upKey, err := issueLeaf(
		"cp-upload.internal",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		[]string{"cp-upload.internal"},
		nil,
	)
	if err != nil {
		return nil, err
	}
	return &linkBundle{
		caPEM:         caPEM,
		uploadCertPEM: upCert,
		uploadKeyPEM:  upKey,
		exitCertPEM:   exitCert,
		exitKeyPEM:    exitKey,
	}, nil
}

func askPrompt(r *bufio.Reader, out io.Writer, label, def string) (string, error) {
	if def != "" {
		_, _ = fmt.Fprintf(out, "%s [%s]: ", label, def)
	} else {
		_, _ = fmt.Fprintf(out, "%s: ", label)
	}
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	val := strings.TrimSpace(line)
	if val == "" {
		return def, nil
	}
	return val, nil
}

// runInit implements `init` to generate upload/ and exit/ deployment folders.
func runInit(args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	upload := fs.String("upload", "", "upload host:port")
	download := fs.String("download", "", "download host:port")
	downloadName := fs.String("download-name", "", "name or IP on exit TLS certificate")
	backhaul := fs.String("backhaul", "", "private link host:port")
	outDir := fs.String("out", "cp-deployment", "new folder")
	uploadFrontCIDRs := fs.String("upload-front-cidrs", "", "trusted upload proxy networks, comma separated")
	downloadFrontCIDRs := fs.String("download-front-cidrs", "", "trusted download proxy networks, comma separated")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *upload == "" && *download == "" {
		r := bufio.NewReader(in)
		var err error
		if *upload, err = askPrompt(r, out, "Upload host and port (e.g. up.example.org:443)", ""); err != nil {
			return err
		}
		if *download, err = askPrompt(r, out, "Download host and port (e.g. down.example.org:443)", ""); err != nil {
			return err
		}
		if *downloadName, err = askPrompt(r, out, "Download certificate name or IP (Enter to use download host)", ""); err != nil {
			return err
		}
		if *backhaul, err = askPrompt(r, out, "Backhaul host and port (Enter to use download host on port 9443)", ""); err != nil {
			return err
		}
		fronted, err := askPrompt(r, out, "Using a trusted proxy or CDN? Enter 1 to restrict direct access, or press Enter", "")
		if err != nil {
			return err
		}
		if fronted == "1" {
			if *uploadFrontCIDRs, err = askPrompt(r, out, "Trusted upload proxy networks (CIDRs, comma separated)", ""); err != nil {
				return err
			}
			if *downloadFrontCIDRs, err = askPrompt(r, out, "Trusted download proxy networks (CIDRs, comma separated)", ""); err != nil {
				return err
			}
			if *backhaul == "" {
				if *backhaul, err = askPrompt(r, out, "Separate backhaul host and port", ""); err != nil {
					return err
				}
			}
		}
	}

	upHost, upPort, err := splitEndpoint(*upload)
	if err != nil {
		return err
	}
	downHost, downPort, err := splitEndpoint(*download)
	if err != nil {
		return err
	}
	if *backhaul == "" {
		*backhaul = net.JoinHostPort(downHost, strconv.Itoa(defaultBackhaulPort))
	}
	bhHost, bhPort, err := splitEndpoint(*backhaul)
	if err != nil {
		return err
	}
	upFronts, err := parsePrefixes(*uploadFrontCIDRs)
	if err != nil {
		return err
	}
	downFronts, err := parsePrefixes(*downloadFrontCIDRs)
	if err != nil {
		return err
	}
	if err := validateFronted(upHost, downHost, *downloadName, bhHost, upFronts, downFronts); err != nil {
		return err
	}

	tok, err := randomToken(10)
	if err != nil {
		return err
	}
	sessionPath := "/" + tok
	userID, err := newUUID()
	if err != nil {
		return err
	}

	tlsName := strings.TrimSpace(*downloadName)
	if tlsName == "" {
		tlsName = downHost
	}

	upCfg := &Settings{
		Role:            "upload",
		Upload:          net.JoinHostPort(upHost, strconv.Itoa(upPort)),
		Download:        net.JoinHostPort(downHost, strconv.Itoa(downPort)),
		DownloadTLSName: tlsName,
		Backhaul:        net.JoinHostPort(bhHost, strconv.Itoa(bhPort)),
		PublicListen:    fmt.Sprintf("0.0.0.0:%d", upPort),
		Admin:           defaultAdminAddr,
		Path:            sessionPath,
		FrontNetworks:   upFronts,
	}
	exitCfg := &Settings{
		Role:            "exit",
		Upload:          upCfg.Upload,
		Download:        upCfg.Download,
		DownloadTLSName: tlsName,
		Backhaul:        upCfg.Backhaul,
		PublicListen:    fmt.Sprintf("0.0.0.0:%d", downPort),
		BackListen:      fmt.Sprintf("0.0.0.0:%d", bhPort),
		Core:            defaultCoreAddr,
		Admin:           defaultAdminAddr,
		Path:            sessionPath,
		FrontNetworks:   downFronts,
	}

	certs, err := issuePairCerts(bhHost)
	if err != nil {
		return err
	}
	coreObj, err := coreConfig(exitCfg, "first-user", userID)
	if err != nil {
		return err
	}

	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(absOut); err == nil {
		return fmt.Errorf("output folder %s already exists", absOut)
	}
	stage, err := os.MkdirTemp(filepath.Dir(absOut), ".cp-setup-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stage)
		}
	}()

	writeRole := func(sub string, cfg *Settings, certPEM, keyPEM []byte, coreData map[string]any) error {
		d := filepath.Join(stage, sub)
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := saveSettings(d, cfg); err != nil {
			return err
		}
		for name, content := range map[string][]byte{
			"link-ca.pem":   certs.caPEM,
			"link-cert.pem": certPEM,
			"link-key.pem":  keyPEM,
		} {
			if err := saveAtomic(filepath.Join(d, name), content, 0o600); err != nil {
				return err
			}
		}
		if coreData != nil {
			b, err := writeJSONBytes(coreData)
			if err != nil {
				return err
			}
			if err := saveAtomic(filepath.Join(d, "core.json"), b, 0o640); err != nil {
				return err
			}
		}
		return nil
	}

	if err := writeRole("upload", upCfg, certs.uploadCertPEM, certs.uploadKeyPEM, nil); err != nil {
		return err
	}
	if err := writeRole("exit", exitCfg, certs.exitCertPEM, certs.exitKeyPEM, coreObj); err != nil {
		return err
	}
	if err := os.Rename(stage, absOut); err != nil {
		return err
	}
	cleanup = false

	_, _ = fmt.Fprintf(out, "Created %s; copy upload/ and exit/ to their respective servers.\n", absOut)
	return nil
}
