package main

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const downloadAttachTimeout = 20 * time.Second

type policyRule struct {
	prefix netip.Prefix
	limit  int
}

type liveSession struct {
	addr         netip.Addr
	hasDownload  bool
	uploadActive bool
	dlActive     bool
	dlCancel     context.CancelFunc
	timer        *time.Timer
}

// liveLimits enforces per-session upload/download pairing and optional CIDR address limits.
type liveLimits struct {
	policyPath string

	mu       sync.Mutex
	modTime  time.Time
	rules    []policyRule
	sessions map[string]*liveSession
	byAddr   map[netip.Addr]int
}

func newLiveLimits(policyPath string) (*liveLimits, error) {
	ll := &liveLimits{
		policyPath: policyPath,
		sessions:   make(map[string]*liveSession),
		byAddr:     make(map[netip.Addr]int),
	}
	if policyPath != "" {
		if err := ll.reload(); err != nil {
			return nil, fmt.Errorf("live address policy: %w", err)
		}
	}
	return ll, nil
}

func (ll *liveLimits) reload() error {
	if ll.policyPath == "" {
		return nil
	}
	info, err := os.Stat(ll.policyPath)
	if err != nil {
		return err
	}
	var raw map[string]int
	if err := readJSON(ll.policyPath, &raw); err != nil {
		return fmt.Errorf("invalid address policy")
	}
	rules := make([]policyRule, 0, len(raw))
	for k, lim := range raw {
		if lim < 0 {
			return fmt.Errorf("invalid address policy entry")
		}
		var pfx netip.Prefix
		if p, err := netip.ParsePrefix(strings.TrimSpace(k)); err == nil {
			pfx = p.Masked()
		} else if a, err := netip.ParseAddr(strings.TrimSpace(k)); err == nil {
			a = a.Unmap()
			bits := 32
			if a.Is6() {
				bits = 128
			}
			pfx = netip.PrefixFrom(a, bits)
		} else {
			return fmt.Errorf("invalid address policy entry")
		}
		rules = append(rules, policyRule{prefix: pfx, limit: lim})
	}

	ll.mu.Lock()
	ll.modTime = info.ModTime()
	ll.rules = rules
	ll.mu.Unlock()
	return nil
}

func (ll *liveLimits) watch(ctx context.Context) {
	if ll.policyPath == "" {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			info, err := os.Stat(ll.policyPath)
			if err != nil {
				continue
			}
			ll.mu.Lock()
			changed := !info.ModTime().Equal(ll.modTime)
			ll.mu.Unlock()
			if changed {
				_ = ll.reload()
			}
		}
	}
}

func (ll *liveLimits) limitFor(addr netip.Addr) (int, bool) {
	addr = addr.Unmap()
	bestBits := -1
	bestLimit := 0
	for _, r := range ll.rules {
		if r.prefix.Contains(addr) && r.prefix.Bits() > bestBits {
			bestBits = r.prefix.Bits()
			bestLimit = r.limit
		}
	}
	if bestBits < 0 {
		return 0, false
	}
	return bestLimit, true
}

func (ll *liveLimits) admit(sessionID string, addr netip.Addr, isUpload bool) (int, string) {
	addr = addr.Unmap()
	ll.mu.Lock()
	defer ll.mu.Unlock()

	if !isUpload {
		sess, ok := ll.sessions[sessionID]
		if !ok || !sess.uploadActive {
			return http.StatusBadRequest, "Invalid uplink"
		}
		if sess.dlActive {
			return http.StatusConflict, "Session already active"
		}
		sess.dlActive = true
		sess.hasDownload = true
		if sess.timer != nil {
			sess.timer.Stop()
			sess.timer = nil
		}
		return 0, ""
	}

	if sess, exists := ll.sessions[sessionID]; exists && sess.uploadActive {
		return http.StatusConflict, "Session already active"
	}

	if lim, hasRule := ll.limitFor(addr); hasRule {
		if ll.byAddr[addr] >= lim {
			return http.StatusTooManyRequests, "Address limit"
		}
	}

	sess := &liveSession{
		addr:         addr,
		uploadActive: true,
	}
	ll.sessions[sessionID] = sess
	ll.byAddr[addr]++
	return 0, ""
}

func (ll *liveLimits) attachDownload(sessionID string, cancel context.CancelFunc) {
	ll.mu.Lock()
	defer ll.mu.Unlock()
	sess, ok := ll.sessions[sessionID]
	if !ok {
		return
	}
	sess.dlCancel = cancel
	if sess.timer != nil {
		sess.timer.Stop()
	}
	sess.timer = time.AfterFunc(downloadAttachTimeout, func() {
		ll.cancelDownload(sessionID)
	})
}

func (ll *liveLimits) cancelDownload(sessionID string) {
	ll.mu.Lock()
	sess, ok := ll.sessions[sessionID]
	var cancel context.CancelFunc
	if ok && !sess.dlActive {
		cancel = sess.dlCancel
	}
	ll.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (ll *liveLimits) detach(sessionID string, isUpload bool) {
	ll.mu.Lock()
	defer ll.mu.Unlock()
	sess, ok := ll.sessions[sessionID]
	if !ok {
		return
	}
	if isUpload {
		sess.uploadActive = false
		if sess.timer != nil {
			sess.timer.Stop()
			sess.timer = nil
		}
	} else {
		sess.dlActive = false
	}
	if !sess.uploadActive && !sess.dlActive {
		delete(ll.sessions, sessionID)
		if count := ll.byAddr[sess.addr]; count <= 1 {
			delete(ll.byAddr, sess.addr)
		} else {
			ll.byAddr[sess.addr] = count - 1
		}
	}
}

// timedDownload wraps http.ResponseWriter to apply per-write deadlines on long-lived downloads.
type timedDownload struct {
	http.ResponseWriter
	rc *http.ResponseController
}

func (w timedDownload) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w timedDownload) Write(p []byte) (int, error) {
	if w.rc != nil {
		_ = w.rc.SetWriteDeadline(time.Now().Add(45 * time.Second))
	}
	return w.ResponseWriter.Write(p)
}

func (w timedDownload) FlushError() error {
	if w.rc != nil {
		_ = w.rc.SetWriteDeadline(time.Now().Add(45 * time.Second))
		return w.rc.Flush()
	}
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
	return nil
}

func extractSessionID(basePath string, reqPath string) (string, bool) {
	if !strings.HasPrefix(reqPath, basePath) {
		return "", false
	}
	rest := strings.TrimPrefix(reqPath, basePath)
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		return "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		return "", false
	}
	return basePath + "/" + parts[0], true
}

// wrap enforces liveLimits when an address policy is configured or session tracking applies.
func (ll *liveLimits) wrap(basePath string, next http.Handler) http.Handler {
	if ll == nil || ll.policyPath == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sessionID, ok := extractSessionID(basePath, r.URL.Path)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		addr, ok := originalClientIP(r)
		if !ok {
			http.Error(w, "Client address unavailable", http.StatusBadRequest)
			return
		}
		isUpload := r.Method == http.MethodPost
		if code, msg := ll.admit(sessionID, addr, isUpload); code != 0 {
			http.Error(w, msg, code)
			return
		}
		if !isUpload {
			dlCtx, cancel := context.WithCancel(r.Context())
			defer cancel()
			ll.attachDownload(sessionID, cancel)
			r = r.WithContext(dlCtx)
		}
		defer ll.detach(sessionID, isUpload)

		rc := http.NewResponseController(w)
		next.ServeHTTP(timedDownload{ResponseWriter: w, rc: rc}, r)
	})
}
