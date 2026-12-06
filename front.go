package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// parsePrefixes parses a comma-separated list of IPv4 or IPv6 CIDR prefixes.
func parsePrefixes(csv string) ([]netip.Prefix, error) {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil, nil
	}
	parts := strings.Split(csv, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, raw := range parts {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("use explicit IPv4 or IPv6 proxy CIDRs, got %q", item)
		}
		out = append(out, pfx.Masked())
	}
	return out, nil
}

// validateFronted checks that fronted mode uses DNS hostnames and an isolated backhaul.
func validateFronted(uploadHost, downloadHost, downloadTLSName, backhaulHost string, uploadFronts, downloadFronts []netip.Prefix) error {
	if len(uploadFronts) == 0 && len(downloadFronts) == 0 {
		return nil
	}
	if _, err := netip.ParseAddr(uploadHost); err == nil {
		return fmt.Errorf("fronted mode requires public DNS hostnames, download certificate matching its public name and a separate backhaul address")
	}
	if _, err := netip.ParseAddr(downloadHost); err == nil {
		return fmt.Errorf("fronted mode requires public DNS hostnames, download certificate matching its public name and a separate backhaul address")
	}
	if downloadTLSName != "" && downloadTLSName != downloadHost {
		return fmt.Errorf("fronted mode requires public DNS hostnames, download certificate matching its public name and a separate backhaul address")
	}
	if backhaulHost == downloadHost || backhaulHost == uploadHost {
		return fmt.Errorf("fronted mode requires public DNS hostnames, download certificate matching its public name and a separate backhaul address")
	}
	return nil
}

// frontListener wraps a net.Listener and rejects TCP peers outside FrontNetworks before TLS.
type frontListener struct {
	net.Listener
	allowed []netip.Prefix
}

func (l frontListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if len(l.allowed) == 0 {
			return conn, nil
		}
		ap, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil {
			_ = conn.Close()
			continue
		}
		addr := ap.Addr().Unmap()
		ok := false
		for _, pfx := range l.allowed {
			if pfx.Contains(addr) {
				ok = true
				break
			}
		}
		if ok {
			return conn, nil
		}
		_ = conn.Close()
	}
}
