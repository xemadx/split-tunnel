package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

type zerosReader struct {
	remaining int64
}

func (z *zerosReader) Read(p []byte) (int, error) {
	if z.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > z.remaining {
		n = int(z.remaining)
	}
	clear(p[:n])
	z.remaining -= int64(n)
	return n, nil
}

func fixtureHandler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		expected := "Bearer " + token
		if token != "" && subtle.ConstantTimeCompare([]byte(auth), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")

		switch r.Method {
		case http.MethodPost:
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				http.Error(w, "incomplete", http.StatusBadRequest)
				return
			}
			_, _ = fmt.Fprintf(w, "%d\n", n)
		case http.MethodGet:
			szStr := r.URL.Query().Get("bytes")
			sz, err := strconv.ParseInt(szStr, 10, 64)
			if err != nil || sz <= 0 || sz > (1<<32) {
				http.Error(w, "invalid size", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Length", strconv.FormatInt(sz, 10))
			_, _ = io.CopyBuffer(w, &zerosReader{remaining: sz}, make([]byte, 32*1024))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// runFixture starts the local benchmark target server (behind HTTPS reverse proxy on /sample).
func runFixture(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fixture", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "127.0.0.1:19090", "bind address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token := os.Getenv("CP_BENCH_TOKEN")
	if token == "" {
		return fmt.Errorf("set CP_BENCH_TOKEN")
	}

	mux := http.NewServeMux()
	mux.Handle("/sample", fixtureHandler(token))

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 12 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()

	_, _ = fmt.Fprintf(out, "Benchmark fixture on %s\n", *listen)
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// dialSOCKS5 connects to targetAddr ("host:port") through a SOCKS5 proxy without auth.
func dialSOCKS5(ctx context.Context, proxyAddr, targetAddr string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	// Greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return nil, err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return nil, fmt.Errorf("socks5 auth rejected")
	}

	if len(host) > 255 {
		return nil, fmt.Errorf("hostname too long")
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(port))
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("socks5 connect failed: status %d", hdr[1])
	}
	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return nil, err
		}
		addrLen = int(lb[0])
	default:
		return nil, fmt.Errorf("socks5 unknown address type %d", hdr[3])
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return nil, err
	}
	ok = true
	return conn, nil
}

// runBench runs parallel upload and download transfers through the local SOCKS5 proxy.
func runBench(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("target", "", "URL of your /sample fixture")
	socks := fs.String("socks", "127.0.0.1:10808", "client SOCKS5 address")
	mib := fs.Int("mib", 16, "MiB per worker, per direction")
	parallel := fs.Int("parallel", 4, "simultaneous workers")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" || *mib <= 0 || *parallel <= 0 {
		return fmt.Errorf("specify -target, -mib > 0, -parallel > 0")
	}
	token := os.Getenv("CP_BENCH_TOKEN")
	if token == "" {
		return fmt.Errorf("set CP_BENCH_TOKEN to match the fixture")
	}

	tr := &http.Transport{
		DialContext: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			return dialSOCKS5(dCtx, *socks, addr)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	byteSize := int64(*mib) * 1024 * 1024

	runDir := func(name string, upload bool) error {
		start := time.Now()
		var wg sync.WaitGroup
		var mu sync.Mutex
		okCount := 0
		var firstErr error

		for i := 0; i < *parallel; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var req *http.Request
				var err error
				if upload {
					req, err = http.NewRequestWithContext(ctx, http.MethodPost, *target, &zerosReader{remaining: byteSize})
					req.ContentLength = byteSize
				} else {
					sep := "?"
					if len(*target) > 0 && (*target)[len(*target)-1] == '?' {
						sep = ""
					}
					req, err = http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s%sbytes=%d", *target, sep, byteSize), nil)
				}
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := client.Do(req)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("HTTP %d", resp.StatusCode)
					}
					mu.Unlock()
					return
				}
				if upload {
					body, _ := io.ReadAll(resp.Body)
					var got int64
					_, _ = fmt.Sscanf(string(body), "%d", &got)
					if got != byteSize {
						mu.Lock()
						if firstErr == nil {
							firstErr = fmt.Errorf("fixture did not verify upload")
						}
						mu.Unlock()
						return
					}
				} else {
					n, err := io.Copy(io.Discard, resp.Body)
					if err != nil || n != byteSize {
						mu.Lock()
						if firstErr == nil {
							firstErr = fmt.Errorf("incomplete download: %d/%d", n, byteSize)
						}
						mu.Unlock()
						return
					}
				}
				mu.Lock()
				okCount++
				mu.Unlock()
			}()
		}
		wg.Wait()
		elapsed := time.Since(start).Seconds()
		if elapsed <= 0 {
			elapsed = 0.001
		}
		totalBits := float64(int64(okCount)*byteSize) * 8.0
		mbps := (totalBits / 1_000_000.0) / elapsed
		_, _ = fmt.Fprintf(out, "%s | %d/%d complete | %.1f Mbit/s | %.2fs\n", name, okCount, *parallel, mbps, elapsed)
		return firstErr
	}

	if err := runDir("upload", true); err != nil {
		return err
	}
	return runDir("download", false)
}
