package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSettingsValidate(t *testing.T) {
	base := func() *Settings {
		return &Settings{
			Role:            "exit",
			Upload:          "up.example.org:443",
			Download:        "down.example.org:443",
			DownloadTLSName: "down.example.org",
			Backhaul:        "link.example.org:9443",
			PublicListen:    "0.0.0.0:443",
			BackListen:      "0.0.0.0:9443",
			Core:            "127.0.0.1:19081",
			Admin:           "127.0.0.1:19080",
			Path:            "/abc123",
		}
	}

	if err := base().validate(); err != nil {
		t.Fatalf("valid exit config failed: %v", err)
	}

	s := base()
	s.BackhaulPrewarm = true
	if err := s.validate(); err == nil {
		t.Fatal("expected error for BackhaulPrewarm on exit node")
	}

	s = base()
	s.Role = "upload"
	s.BackhaulPrewarm = true
	s.BackhaulMaxAgeSeconds = 120
	if err := s.validate(); err != nil {
		t.Fatalf("valid upload prewarm failed: %v", err)
	}

	s = base()
	s.LiveAddressPolicy = "relative/path.json"
	if err := s.validate(); err == nil {
		t.Fatal("expected error for relative LiveAddressPolicy")
	}

	s = base()
	s.InboundRoutes = map[string]string{"/connect/panel": "127.0.0.1:19101"}
	if err := s.validate(); err != nil {
		t.Fatalf("valid inbound route failed: %v", err)
	}
}

func TestSetupUsersAndPanel(t *testing.T) {
	tmp := t.TempDir()
	outDir := filepath.Join(tmp, "deploy")

	var buf bytes.Buffer
	err := runInit([]string{
		"--upload", "up.example.org:443",
		"--download", "down.example.org:443",
		"--download-name", "tls.example.org",
		"--backhaul", "link.example.org:9443",
		"--out", outDir,
	}, strings.NewReader(""), &buf)
	if err != nil {
		t.Fatalf("runInit failed: %v", err)
	}

	exitDir := filepath.Join(outDir, "exit")
	upDir := filepath.Join(outDir, "upload")

	// Verify mTLS cert chain loads cleanly for both roles
	if _, err := loadLinkTLS(exitDir, "exit"); err != nil {
		t.Fatalf("loadLinkTLS exit failed: %v", err)
	}
	if _, err := loadLinkTLS(upDir, "upload"); err != nil {
		t.Fatalf("loadLinkTLS upload failed: %v", err)
	}

	// Verify core.json blackhole rules exist
	coreBytes, err := os.ReadFile(filepath.Join(exitDir, "core.json"))
	if err != nil {
		t.Fatalf("read core.json: %v", err)
	}
	if !strings.Contains(string(coreBytes), "169.254.0.0/16") || !strings.Contains(string(coreBytes), "blackhole") {
		t.Fatal("core.json missing private CIDR blackhole rule")
	}

	// Test user add/list/link/json/remove
	buf.Reset()
	if err := runUserCmd(exitDir, []string{"add", "mina"}, &buf); err != nil {
		t.Fatalf("user add failed: %v", err)
	}
	buf.Reset()
	if err := runUserCmd(exitDir, []string{"link", "mina"}, &buf); err != nil {
		t.Fatalf("user link failed: %v", err)
	}
	link := strings.TrimSpace(buf.String())
	if !strings.HasPrefix(link, "vless://") || !strings.Contains(link, "tls.example.org") {
		t.Fatalf("unexpected vless link: %s", link)
	}

	buf.Reset()
	if err := runUserCmd(exitDir, []string{"json", "mina"}, &buf); err != nil {
		t.Fatalf("user json failed: %v", err)
	}
	var clientJSON map[string]any
	if err := json.Unmarshal(buf.Bytes(), &clientJSON); err != nil {
		t.Fatalf("invalid client json: %v", err)
	}

	buf.Reset()
	if err := runPanelRoute(exitDir, []string{"add", "/connect/shop", "127.0.0.1:19101"}, &buf); err != nil {
		t.Fatalf("panel add exit failed: %v", err)
	}
	buf.Reset()
	if err := runPanelRoute(upDir, []string{"add", "/connect/shop", "-"}, &buf); err != nil {
		t.Fatalf("panel add upload failed: %v", err)
	}
	buf.Reset()
	if err := runPanelRoute(exitDir, []string{"link", "/connect/shop", "e3ea1716-6ef8-439a-891f-a8a47bf7627c", "admin"}, &buf); err != nil {
		t.Fatalf("panel link failed: %v", err)
	}
	panelLink := strings.TrimSpace(buf.String())
	if !strings.HasPrefix(panelLink, "vless://e3ea1716-6ef8-439a-891f-a8a47bf7627c@") || !strings.Contains(panelLink, "%2Fconnect%2Fshop") {
		t.Fatalf("unexpected panel link: %s", panelLink)
	}
}

func TestFrontListenerAndEdgeConfig(t *testing.T) {
	var buf bytes.Buffer
	if err := runFrontConfig([]string{"--listen", "0.0.0.0:443", "--origin", "10.24.0.1:443"}, &buf); err != nil {
		t.Fatalf("runFrontConfig failed: %v", err)
	}
	if !strings.Contains(buf.String(), "mode tcp") || !strings.Contains(buf.String(), "server node 10.24.0.1:443") {
		t.Fatalf("unexpected haproxy config:\n%s", buf.String())
	}

	pfx, err := parsePrefixes("127.0.0.1/32")
	if err != nil {
		t.Fatalf("parsePrefixes failed: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := frontListener{Listener: rawLn, allowed: pfx}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	c, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatalf("dial loopback failed: %v", err)
	}
	_ = c.Close()
	<-done
}

func TestLiveLimits(t *testing.T) {
	tmp := t.TempDir()
	polPath := filepath.Join(tmp, "policy.json")
	if err := os.WriteFile(polPath, []byte(`{"198.51.100.0/24": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ll, err := newLiveLimits(polPath)
	if err != nil {
		t.Fatalf("newLiveLimits failed: %v", err)
	}

	ip1 := netip.MustParseAddr("198.51.100.10")
	if code, msg := ll.admit("/p/s1", ip1, false); code == 0 {
		t.Fatalf("expected error for download before upload, got ok")
	} else if msg != "Invalid uplink" {
		t.Fatalf("unexpected msg: %s", msg)
	}

	if code, msg := ll.admit("/p/s1", ip1, true); code != 0 {
		t.Fatalf("expected upload admit ok, got %d %s", code, msg)
	}
	if code, msg := ll.admit("/p/s2", ip1, true); code != http.StatusTooManyRequests || msg != "Address limit" {
		t.Fatalf("expected Address limit, got %d %s", code, msg)
	}
	if code, msg := ll.admit("/p/s1", ip1, false); code != 0 {
		t.Fatalf("expected download admit ok, got %d %s", code, msg)
	}
	ll.detach("/p/s1", true)
	ll.detach("/p/s1", false)

	if code, msg := ll.admit("/p/s2", ip1, true); code != 0 {
		t.Fatalf("expected s2 admit after detach, got %d %s", code, msg)
	}
}

func TestPoolTransportAndForward(t *testing.T) {
	certs, err := issuePairCerts("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	exitCert, err := tls.X509KeyPair(certs.exitCertPEM, certs.exitKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	upCert, err := tls.X509KeyPair(certs.uploadCertPEM, certs.uploadKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certs.caPEM)

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Got-Client", r.Header.Get("X-CP-Tunnel-Client-IP"))
		_, _ = w.Write([]byte("echo:" + string(b)))
	}))
	backend.EnableHTTP2 = true
	backend.TLS = &tls.Config{
		Certificates: []tls.Certificate{exitCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{"h2"},
	}
	backend.StartTLS()
	defer backend.Close()

	baseTr := newRelayTransport(&tls.Config{
		Certificates: []tls.Certificate{upCert},
		RootCAs:      pool,
		ServerName:   "cp-exit.internal",
		NextProtos:   []string{"h2"},
	})
	var prewarms atomic.Uint64
	pt := newPoolTransport(baseTr, 1, true, backend.URL+"/", &prewarms)
	defer pt.close()
	pt.bornAt = time.Now().Add(-2 * time.Second)
	pt.warmLane(context.Background())
	if prewarms.Load() != 1 {
		t.Fatalf("expected 1 prewarm, got %d", prewarms.Load())
	}

	m := &relayMetrics{}
	bp := newBufferPool()
	fwd := forwardHandler(pt, "https", strings.TrimPrefix(backend.URL, "https://"), true, bp, m)

	req := httptest.NewRequest(http.MethodPost, "https://up.example.org/abc/1", strings.NewReader("hello-xhttp"))
	req.RemoteAddr = "203.0.113.5:54321"
	rec := httptest.NewRecorder()
	fwd.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "echo:hello-xhttp" {
		t.Fatalf("unexpected forward response: %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Got-Client") != "203.0.113.5" {
		t.Fatalf("expected X-Got-Client=203.0.113.5, got %q", rec.Header().Get("X-Got-Client"))
	}
	if m.uploadBodyBytes.Load() != uint64(len("hello-xhttp")) {
		t.Fatalf("unexpected upload byte count: %d", m.uploadBodyBytes.Load())
	}
}

func TestFixtureHandler(t *testing.T) {
	h := fixtureHandler("secret123")
	ts := httptest.NewServer(h)
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/sample?bytes=1024", nil)
	req.Header.Set("Authorization", "Bearer secret123")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || len(b) != 1024 {
		t.Fatalf("unexpected fixture response: %d len=%d", resp.StatusCode, len(b))
	}
}

func TestStreamingFlushWhileOpen(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("chunk-1"))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()

	m := &relayMetrics{}
	bp := newBufferPool()
	fwd := forwardHandler(newRelayTransport(nil), "http", strings.TrimPrefix(upstream.URL, "http://"), false, bp, m)

	edge := httptest.NewUnstartedServer(fwd)
	edge.EnableHTTP2 = true
	edge.StartTLS()
	defer edge.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, edge.URL+"/stream/1", nil)
	resp, err := edge.Client().Do(req)
	if err != nil {
		t.Fatalf("GET stream failed: %v", err)
	}
	defer resp.Body.Close()

	got := make([]byte, len("chunk-1"))
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatalf("expected immediate flushed chunk while stream open, got err=%v", err)
	}
	if string(got) != "chunk-1" {
		t.Fatalf("unexpected chunk: %q", string(got))
	}
}
