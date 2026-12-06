package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	copyBufferSize = 32 * 1024
	versionString  = "1.1.1-oss"
)

type relayMetrics struct {
	activeStreams     atomic.Int64
	acceptedStreams   atomic.Uint64
	busyRejections    atomic.Uint64
	upstreamErrors    atomic.Uint64
	uploadBodyBytes   atomic.Uint64
	downloadBodyBytes atomic.Uint64
	backhaulPrewarms  atomic.Uint64
}

type bufferPool struct {
	pool sync.Pool
}

func newBufferPool() *bufferPool {
	return &bufferPool{
		pool: sync.Pool{
			New: func() any {
				b := make([]byte, copyBufferSize)
				return &b
			},
		},
	}
}

func (p *bufferPool) Get() *[]byte {
	return p.pool.Get().(*[]byte)
}

func (p *bufferPool) Put(b *[]byte) {
	if b != nil && len(*b) == copyBufferSize {
		p.pool.Put(b)
	}
}

type trackedBody struct {
	io.ReadCloser
	counter *atomic.Uint64
}

func (t trackedBody) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 && t.counter != nil {
		t.counter.Add(uint64(n))
	}
	return n, err
}

type countedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

type cappedListener struct {
	net.Listener
	max     int
	metrics *relayMetrics
}

func (l *cappedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.max > 0 {
			cur := l.metrics.activeStreams.Load()
			if cur >= int64(l.max) {
				l.metrics.busyRejections.Add(1)
				_ = conn.Close()
				continue
			}
		}
		l.metrics.activeStreams.Add(1)
		l.metrics.acceptedStreams.Add(1)
		return &countedConn{
			Conn: conn,
			onClose: func() {
				l.metrics.activeStreams.Add(-1)
			},
		}, nil
	}
}

func originalClientIP(r *http.Request) (netip.Addr, bool) {
	if raw := strings.TrimSpace(r.Header.Get("X-CP-Tunnel-Client-IP")); raw != "" {
		if addr, err := netip.ParseAddr(raw); err == nil {
			return addr.Unmap(), true
		}
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap(), true
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func loadLinkTLS(dir, role string) (*tls.Config, error) {
	certPath := filepath.Join(dir, "link-cert.pem")
	keyPath := filepath.Join(dir, "link-key.pem")
	caPath := filepath.Join(dir, "link-ca.pem")

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid link-ca.pem")
	}

	if role == "exit" {
		return &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			NextProtos:   []string{"h2"},
		}, nil
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   "cp-exit.internal",
		NextProtos:   []string{"h2"},
	}, nil
}

func loadPublicCertificate(dir, expectedHost string) (tls.Certificate, error) {
	tlsDir := strings.TrimSpace(os.Getenv("CP_TLS_DIR"))
	if tlsDir == "" {
		tlsDir = dir
	}
	certPath := filepath.Join(tlsDir, "public.pem")
	keyPath := filepath.Join(tlsDir, "public.key")

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("public certificate: %w", err)
	}
	if len(pair.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("public certificate: %w", err)
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return tls.Certificate{}, fmt.Errorf("public certificate: expired or not yet valid")
		}
		if expectedHost != "" {
			if err := leaf.VerifyHostname(expectedHost); err != nil {
				return tls.Certificate{}, fmt.Errorf("public certificate: %w", err)
			}
		}
	}
	return pair, nil
}

var strippedHeaders = []string{
	"Connection",
	"Proxy-Authorization",
	"X-Forwarded-For",
	"X-Forwarded-Proto",
	"X-Forwarded-Host",
	"X-Real-IP",
	"X-CP-Tunnel-Client-IP",
}

func forwardHandler(rt http.RoundTripper, scheme, upstreamHost string, forwardClientIP bool, pool *bufferPool, m *relayMetrics) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isUpload := r.Method == http.MethodPost
		if rc := http.NewResponseController(w); rc != nil {
			_ = rc.EnableFullDuplex()
		}

		outReq := r.Clone(r.Context())
		outReq.RequestURI = ""
		outReq.URL.Scheme = scheme
		outReq.URL.Host = upstreamHost

		for _, h := range strippedHeaders {
			outReq.Header.Del(h)
		}
		if forwardClientIP {
			if ip, ok := originalClientIP(r); ok {
				outReq.Header.Set("X-CP-Tunnel-Client-IP", ip.String())
				outReq.Header.Set("X-Forwarded-For", ip.String())
			}
		}
		if isUpload && r.Body != nil {
			outReq.Body = trackedBody{ReadCloser: r.Body, counter: &m.uploadBodyBytes}
		}

		resp, err := rt.RoundTrip(outReq)
		if err != nil {
			m.upstreamErrors.Add(1)
			http.Error(w, "Upstream unavailable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)

		buf := pool.Get()
		defer pool.Put(buf)

		var src io.Reader = resp.Body
		if !isUpload {
			src = trackedBody{ReadCloser: resp.Body, counter: &m.downloadBodyBytes}
		}
		_, _ = flushCopy(w, src, *buf)
	})
}

// flushCopy copies streaming response bytes and flushes each chunk immediately
// so small XHTTP control/data frames never stall in HTTP/2 server buffers.
func flushCopy(w http.ResponseWriter, src io.Reader, buf []byte) (int64, error) {
	rc := http.NewResponseController(w)
	fl, hasFlusher := w.(http.Flusher)
	var total int64
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := w.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if rc != nil {
				_ = rc.Flush()
			} else if hasFlusher {
				fl.Flush()
			}
			if ew != nil {
				return total, ew
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}

func routeInbounds(s *Settings, limits *liveLimits, defaultHandler http.Handler, extraHandlers map[string]http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(s.Path+"/", limits.wrap(s.Path, defaultHandler))
	mux.Handle(s.Path, limits.wrap(s.Path, defaultHandler))

	for path, h := range extraHandlers {
		p := strings.TrimSuffix(path, "/")
		mux.Handle(p+"/", limits.wrap(p, h))
		mux.Handle(p, limits.wrap(p, h))
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, s.Path) {
			mux.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/connect/") {
			mux.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func newRelayTransport(tlsCfg *tls.Config) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   256,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 45 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		WriteBufferSize:       1024 * 1024,
		ReadBufferSize:        1024 * 1024,
	}
}

func newHTTPServer(handler http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 12 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
}

// runServe starts the streaming relay and local admin/dashboard HTTP server.
func runServe(ctx context.Context, dir string, out io.Writer) error {
	s, err := loadSettings(dir)
	if err != nil {
		return err
	}
	limits, err := newLiveLimits(s.LiveAddressPolicy)
	if err != nil {
		return err
	}
	capInfo := measureCapacity(s.MaxStreams)
	if _, ok := os.LookupEnv("GOMEMLIMIT"); !ok && capInfo.MemoryMiB > 0 {
		limitBytes := (capInfo.MemoryMiB * 1024 * 1024 * 80) / 100
		debug.SetMemoryLimit(limitBytes)
	}

	m := &relayMetrics{}
	pool := newBufferPool()

	expectedHost := ""
	if s.Role == "upload" {
		expectedHost, _, _ = splitEndpoint(s.Upload)
	} else {
		expectedHost = s.effectiveDownloadTLSName()
	}
	pubCert, err := loadPublicCertificate(dir, expectedHost)
	if err != nil {
		return err
	}
	pubTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pubCert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	linkTLSCfg, err := loadLinkTLS(dir, s.Role)
	if err != nil {
		return err
	}

	var servers []*http.Server
	var pt *poolTransport

	if s.Role == "upload" {
		baseTr := newRelayTransport(linkTLSCfg)
		warmURL := "https://" + s.Backhaul + "/"
		pt = newPoolTransport(baseTr, s.BackhaulMaxAgeSeconds, s.BackhaulPrewarm, warmURL, &m.backhaulPrewarms)
		pt.startWarmers(ctx, capInfo.Pools)

		defaultFwd := forwardHandler(pt, "https", s.Backhaul, s.ForwardClientIP, pool, m)
		extra := make(map[string]http.Handler, len(s.InboundRoutes))
		for p := range s.InboundRoutes {
			extra[p] = defaultFwd
		}
		handler := routeInbounds(s, limits, defaultFwd, extra)
		pubSrv := newHTTPServer(handler, pubTLS)

		rawLn, err := net.Listen("tcp", s.PublicListen)
		if err != nil {
			return err
		}
		ln := &cappedListener{
			Listener: frontListener{Listener: rawLn, allowed: s.FrontNetworks},
			max:      s.MaxStreams,
			metrics:  m,
		}
		servers = append(servers, pubSrv)
		go func() { _ = pubSrv.ServeTLS(ln, "", "") }()
	} else {
		coreTr := newRelayTransport(nil)
		coreTr.TLSHandshakeTimeout = 8 * time.Second

		defaultFwd := forwardHandler(coreTr, "http", s.Core, s.ForwardClientIP, pool, m)
		extra := make(map[string]http.Handler, len(s.InboundRoutes))
		for p, target := range s.InboundRoutes {
			extra[p] = forwardHandler(coreTr, "http", target, s.ForwardClientIP, pool, m)
		}
		handler := routeInbounds(s, limits, defaultFwd, extra)

		// Public listener for direct client downloads (GET)
		pubSrv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				http.Error(w, "Method not allowed on exit download path", http.StatusMethodNotAllowed)
				return
			}
			handler.ServeHTTP(w, r)
		}), pubTLS)
		rawPubLn, err := net.Listen("tcp", s.PublicListen)
		if err != nil {
			return err
		}
		pubLn := &cappedListener{
			Listener: frontListener{Listener: rawPubLn, allowed: s.FrontNetworks},
			max:      s.MaxStreams,
			metrics:  m,
		}
		servers = append(servers, pubSrv)
		go func() { _ = pubSrv.ServeTLS(pubLn, "", "") }()

		// Private mTLS backhaul listener for upload relay (POST / HEAD prewarm)
		backSrv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			handler.ServeHTTP(w, r)
		}), linkTLSCfg)
		backLn, err := net.Listen("tcp", s.BackListen)
		if err != nil {
			return err
		}
		servers = append(servers, backSrv)
		go func() { _ = backSrv.ServeTLS(backLn, "", "") }()
	}

	// Local loopback admin/dashboard server
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("GET /{$}", serveDashboard)
	adminMux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"role":                s.Role,
			"capacity":            capInfo,
			"active_streams":      m.activeStreams.Load(),
			"accepted_streams":    m.acceptedStreams.Load(),
			"busy_rejections":     m.busyRejections.Load(),
			"upstream_errors":     m.upstreamErrors.Load(),
			"upload_body_bytes":   m.uploadBodyBytes.Load(),
			"download_body_bytes": m.downloadBodyBytes.Load(),
			"backhaul_prewarms":   m.backhaulPrewarms.Load(),
		})
	})
	adminMux.HandleFunc("GET /profiles", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		stream, _ := clientStream(s, "")
		paths := make([]string, 0, 1+len(s.InboundRoutes))
		paths = append(paths, s.Path)
		for p := range s.InboundRoutes {
			paths = append(paths, p)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"upload": s.Upload,
			"paths":  paths,
			"stream": stream,
		})
	})
	adminLn, err := net.Listen("tcp", s.Admin)
	if err != nil {
		return err
	}
	adminSrv := newHTTPServer(adminMux, nil)
	servers = append(servers, adminSrv)
	go func() { _ = adminSrv.Serve(adminLn) }()

	go limits.watch(ctx)

	limitLabel := "unlimited"
	if s.MaxStreams > 0 {
		limitLabel = fmt.Sprint(s.MaxStreams)
	}
	_, _ = fmt.Fprintf(out, "Split Tunnel %s | %s | public %s | status %s | stream limit %s | pools %d\n",
		versionString, s.Role, s.PublicListen, s.Admin, limitLabel, capInfo.Pools)

	<-ctx.Done()

	shCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for _, srv := range servers {
		sRef := srv
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sRef.Shutdown(shCtx)
		}()
	}
	wg.Wait()
	if pt != nil {
		pt.close()
	}
	return nil
}
