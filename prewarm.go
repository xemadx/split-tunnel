package main

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	prewarmTimeout = 3999 * time.Millisecond
)

// poolTransport rotates underlying http.Transport clones after maxAge and optionally pre-warms lanes.
type poolTransport struct {
	base    *http.Transport
	maxAge  time.Duration
	prewarm bool
	warmURL string
	counter *atomic.Uint64

	mu      sync.Mutex
	current *http.Transport
	bornAt  time.Time
}

func newPoolTransport(base *http.Transport, maxAgeSeconds int, prewarm bool, warmURL string, counter *atomic.Uint64) *poolTransport {
	pt := &poolTransport{
		base:    base,
		maxAge:  time.Duration(maxAgeSeconds) * time.Second,
		prewarm: prewarm,
		warmURL: warmURL,
		counter: counter,
		current: base.Clone(),
		bornAt:  time.Now(),
	}
	return pt
}

func (pt *poolTransport) startWarmers(ctx context.Context, workers int) {
	if !pt.prewarm || pt.maxAge <= 0 || pt.warmURL == "" {
		return
	}
	if workers < 1 {
		workers = 1
	}
	interval := pt.maxAge / 2
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pt.warmLane(ctx)
			}
		}
	}()
}

func (pt *poolTransport) warmLane(ctx context.Context) {
	pt.mu.Lock()
	age := time.Since(pt.bornAt)
	if pt.maxAge <= 0 || age < pt.maxAge/2 {
		pt.mu.Unlock()
		return
	}
	pt.mu.Unlock()

	candidate := pt.base.Clone()
	wCtx, cancel := context.WithTimeout(ctx, prewarmTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(wCtx, http.MethodHead, pt.warmURL, nil)
	if err != nil {
		candidate.CloseIdleConnections()
		return
	}
	resp, err := candidate.RoundTrip(req)
	if err != nil {
		candidate.CloseIdleConnections()
		return
	}
	_ = resp.Body.Close()

	pt.mu.Lock()
	old := pt.current
	pt.current = candidate
	pt.bornAt = time.Now()
	pt.mu.Unlock()

	if old != nil {
		old.CloseIdleConnections()
	}
	if pt.counter != nil {
		pt.counter.Add(1)
	}
}

func (pt *poolTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr := pt.getTransport()
	return tr.RoundTrip(req)
}

func (pt *poolTransport) getTransport() *http.Transport {
	pt.mu.Lock()
	if pt.maxAge > 0 && time.Since(pt.bornAt) >= pt.maxAge {
		old := pt.current
		pt.current = pt.base.Clone()
		pt.bornAt = time.Now()
		pt.mu.Unlock()
		if old != nil {
			old.CloseIdleConnections()
		}
		return pt.current
	}
	tr := pt.current
	pt.mu.Unlock()
	return tr
}

func (pt *poolTransport) close() {
	pt.mu.Lock()
	tr := pt.current
	pt.current = nil
	pt.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}
