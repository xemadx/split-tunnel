package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	defaultDir         = "/etc/split-tunnel"
	defaultCoreAddr    = "127.0.0.1:19081"
	defaultAdminAddr   = "127.0.0.1:19080"
	defaultBackhaulPort = 9443
	maxUserNameLen     = 64
)

var (
	userNamePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	subPathPattern  = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}(/[0-9]{1,20})?/?$`)
	privateCIDRs    = []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	}
)

// Settings represents the persisted node.json configuration for an upload or exit node.
type Settings struct {
	Role                  string            `json:"Role"`
	Upload                string            `json:"Upload"`
	Download              string            `json:"Download"`
	DownloadTLSName       string            `json:"DownloadTLSName"`
	Backhaul              string            `json:"Backhaul"`
	PublicListen          string            `json:"PublicListen"`
	BackListen            string            `json:"BackListen"`
	Core                  string            `json:"Core"`
	Admin                 string            `json:"Admin"`
	Path                  string            `json:"Path"`
	MaxStreams            int               `json:"MaxStreams"`
	BackhaulMaxAgeSeconds int               `json:"BackhaulMaxAgeSeconds,omitempty"`
	BackhaulPrewarm       bool              `json:"BackhaulPrewarm,omitempty"`
	FrontNetworks         []netip.Prefix    `json:"FrontNetworks"`
	InboundRoutes         map[string]string `json:"InboundRoutes,omitempty"`
	ForwardClientIP       bool              `json:"ForwardClientIP,omitempty"`
	LiveAddressPolicy     string            `json:"LiveAddressPolicy,omitempty"`
}

func configDir() string {
	if v := strings.TrimSpace(os.Getenv("CP_TUNNEL_DIR")); v != "" {
		return v
	}
	return defaultDir
}

func randomToken(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func splitEndpoint(raw string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", 0, fmt.Errorf("invalid host:port %q", raw)
	}
	if !hostOK(host) {
		return "", 0, fmt.Errorf("invalid host:port %q", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, port, nil
}

func hostOK(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if strings.ContainsAny(host, " /\\:@?#'\"") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}

func isLoopbackAddr(raw string) bool {
	host, _, err := splitEndpoint(raw)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func validSessionPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") {
		return false
	}
	trimmed := strings.TrimPrefix(p, "/")
	if trimmed == "" || strings.HasPrefix(trimmed, "connect/") {
		return false
	}
	return subPathPattern.MatchString(trimmed)
}

func validAdditionalInboundPath(p string) bool {
	if !strings.HasPrefix(p, "/connect/") {
		return false
	}
	rest := strings.TrimPrefix(p, "/connect/")
	return rest != "" && subPathPattern.MatchString(rest)
}

func (s *Settings) effectiveDownloadTLSName() string {
	if strings.TrimSpace(s.DownloadTLSName) != "" {
		return strings.TrimSpace(s.DownloadTLSName)
	}
	h, _, err := splitEndpoint(s.Download)
	if err != nil {
		return ""
	}
	return h
}

// validate checks all fields and role invariants of Settings.
func (s *Settings) validate() error {
	if s.Role != "upload" && s.Role != "exit" {
		return fmt.Errorf("role must be upload or exit")
	}
	if _, _, err := splitEndpoint(s.Upload); err != nil {
		return err
	}
	if _, _, err := splitEndpoint(s.Download); err != nil {
		return err
	}
	if s.DownloadTLSName != "" && !hostOK(s.DownloadTLSName) {
		return fmt.Errorf("invalid certificate name, local address or session path")
	}
	if _, _, err := splitEndpoint(s.Backhaul); err != nil {
		return err
	}
	if _, _, err := splitEndpoint(s.PublicListen); err != nil {
		return err
	}
	if !isLoopbackAddr(s.Admin) {
		return fmt.Errorf("invalid certificate name, local address or session path")
	}
	if !validSessionPath(s.Path) {
		return fmt.Errorf("invalid certificate name, local address or session path")
	}
	if s.Role == "exit" {
		if _, _, err := splitEndpoint(s.BackListen); err != nil {
			return err
		}
		if !isLoopbackAddr(s.Core) {
			return fmt.Errorf("invalid certificate name, local address or session path")
		}
	}
	if s.MaxStreams < 0 || s.BackhaulMaxAgeSeconds < 0 {
		return fmt.Errorf("invalid stream or backhaul limit")
	}
	if s.BackhaulPrewarm && (s.Role != "upload" || s.BackhaulMaxAgeSeconds <= 0) {
		return fmt.Errorf("BackhaulPrewarm needs an upload relay with connection renewal enabled")
	}
	if s.LiveAddressPolicy != "" {
		if s.Role != "exit" || !filepath.IsAbs(s.LiveAddressPolicy) {
			return fmt.Errorf("live address enforcement requires an exit and an absolute policy path")
		}
	}
	for p, target := range s.InboundRoutes {
		if !validAdditionalInboundPath(p) {
			return fmt.Errorf("invalid additional inbound path %q", p)
		}
		if s.Role == "exit" {
			if !isLoopbackAddr(target) {
				return fmt.Errorf("additional inbound %q requires a loopback core on exit and an empty target on upload", p)
			}
		} else if strings.TrimSpace(target) != "" {
			return fmt.Errorf("additional inbound %q requires a loopback core on exit and an empty target on upload", p)
		}
	}
	return nil
}

func readJSON(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func writeJSONBytes(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func saveAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func loadSettings(dir string) (*Settings, error) {
	var s Settings
	if err := readJSON(filepath.Join(dir, "node.json"), &s); err != nil {
		return nil, err
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

func saveSettings(dir string, s *Settings) error {
	if err := s.validate(); err != nil {
		return err
	}
	b, err := writeJSONBytes(s)
	if err != nil {
		return err
	}
	return saveAtomic(filepath.Join(dir, "node.json"), b, 0o640)
}

// clientStream builds the Xray VLESS streamSettings map (including downloadSettings).
func clientStream(s *Settings, pathOverride string) (map[string]any, error) {
	upHost, _, err := splitEndpoint(s.Upload)
	if err != nil {
		return nil, err
	}
	downHost, downPort, err := splitEndpoint(s.Download)
	if err != nil {
		return nil, err
	}
	p := s.Path
	if pathOverride != "" {
		p = pathOverride
	}
	downTLS := s.effectiveDownloadTLSName()
	return map[string]any{
		"network":  "xhttp",
		"security": "tls",
		"tlsSettings": map[string]any{
			"serverName":  upHost,
			"fingerprint": "chrome",
			"alpn":        []string{"h2", "http/1.1"},
		},
		"xhttpSettings": map[string]any{
			"path": p,
			"mode": "stream-up",
			"extra": map[string]any{
				"downloadSettings": map[string]any{
					"address":  downHost,
					"port":     downPort,
					"network":  "xhttp",
					"security": "tls",
					"tlsSettings": map[string]any{
						"serverName":  downTLS,
						"fingerprint": "chrome",
						"alpn":        []string{"h2", "http/1.1"},
					},
					"xhttpSettings": map[string]any{
						"path": p,
						"mode": "stream-up",
					},
				},
			},
		},
	}, nil
}

// shareURI generates a vless:// share URI for the given user UUID and label.
func shareURI(s *Settings, userID, label string) (string, error) {
	return shareURIWithPath(s, userID, label, "")
}

func shareURIWithPath(s *Settings, userID, label, pathOverride string) (string, error) {
	upHost, upPort, err := splitEndpoint(s.Upload)
	if err != nil {
		return "", err
	}
	stream, err := clientStream(s, pathOverride)
	if err != nil {
		return "", err
	}
	p := s.Path
	if strings.TrimSpace(pathOverride) != "" {
		p = strings.TrimSpace(pathOverride)
	}
	xhttp := stream["xhttpSettings"].(map[string]any)
	tlsMap := stream["tlsSettings"].(map[string]any)
	extraBytes, err := json.Marshal(xhttp["extra"])
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("security", "tls")
	q.Set("sni", tlsMap["serverName"].(string))
	q.Set("fp", tlsMap["fingerprint"].(string))
	q.Set("alpn", "h2,http/1.1")
	q.Set("type", "xhttp")
	q.Set("path", p)
	q.Set("mode", "stream-up")
	q.Set("extra", string(extraBytes))

	if strings.TrimSpace(label) == "" {
		label = "panel"
	}
	hostPort := net.JoinHostPort(upHost, strconv.Itoa(upPort))
	return fmt.Sprintf("vless://%s@%s?%s#%s", userID, hostPort, q.Encode(), url.QueryEscape("Split Tunnel - "+label)), nil
}

// coreConfig builds the local Xray-core configuration JSON for the exit server.
func coreConfig(s *Settings, firstUserName, firstUserID string) (map[string]any, error) {
	coreHost, corePort, err := splitEndpoint(s.Core)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []any{
			map[string]any{
				"listen":   coreHost,
				"port":     corePort,
				"protocol": "vless",
				"settings": map[string]any{
					"clients": []any{
						map[string]any{
							"id":    firstUserID,
							"email": firstUserName,
						},
					},
					"decryption": "none",
				},
				"streamSettings": map[string]any{
					"network": "xhttp",
					"xhttpSettings": map[string]any{
						"path": s.Path,
						"mode": "stream-up",
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{
				"protocol": "freedom",
				"tag":      "internet",
				"settings": map[string]any{
					"domainStrategy": "UseIP",
				},
			},
			map[string]any{
				"protocol": "blackhole",
				"tag":      "blackhole",
			},
		},
		"routing": map[string]any{
			"domainStrategy": "IPOnDemand",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"ip":          privateCIDRs,
					"outboundTag": "blackhole",
				},
			},
		},
	}, nil
}
