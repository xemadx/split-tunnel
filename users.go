package main

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

type coreClient struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

func loadCoreRaw(dir string) (map[string]any, []any, error) {
	var raw map[string]any
	if err := readJSON(filepath.Join(dir, "core.json"), &raw); err != nil {
		return nil, nil, err
	}
	inbounds, ok := raw["inbounds"].([]any)
	if !ok || len(inbounds) == 0 {
		return nil, nil, fmt.Errorf("invalid VLESS client list")
	}
	inb, ok := inbounds[0].(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("invalid VLESS client list")
	}
	settings, ok := inb["settings"].(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("invalid VLESS client list")
	}
	clients, ok := settings["clients"].([]any)
	if !ok {
		return nil, nil, fmt.Errorf("invalid VLESS client list")
	}
	return raw, clients, nil
}

func saveCoreRaw(dir string, raw map[string]any) error {
	b, err := writeJSONBytes(raw)
	if err != nil {
		return err
	}
	return saveAtomic(filepath.Join(dir, "core.json"), b, 0o640)
}

func clientConfigJSON(s *Settings, userID string) ([]byte, error) {
	upHost, upPort, err := splitEndpoint(s.Upload)
	if err != nil {
		return nil, err
	}
	stream, err := clientStream(s, "")
	if err != nil {
		return nil, err
	}
	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []any{
			map[string]any{
				"listen":   "127.0.0.1",
				"port":     10808,
				"protocol": "socks",
				"settings": map[string]any{
					"udp": true,
				},
			},
		},
		"outbounds": []any{
			map[string]any{
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []any{
						map[string]any{
							"address": upHost,
							"port":    upPort,
							"users": []any{
								map[string]any{
									"id":         userID,
									"encryption": "none",
								},
							},
						},
					},
				},
				"streamSettings": stream,
			},
		},
	}
	return writeJSONBytes(cfg)
}

// runUserCmd implements `user list|add|remove|link|json` on the exit node.
func runUserCmd(dir string, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("use list, link, json, add or remove")
	}
	cmd := args[0]
	var name string
	if len(args) > 1 {
		name = strings.TrimSpace(args[1])
	}

	return withDirLock(dir, func() error {
		s, err := loadSettings(dir)
		if err != nil {
			return err
		}
		if s.Role != "exit" {
			return fmt.Errorf("user management runs on the exit node")
		}
		raw, clients, err := loadCoreRaw(dir)
		if err != nil {
			return err
		}

		findUser := func(target string) (int, string) {
			for i, item := range clients {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				em, _ := m["email"].(string)
				id, _ := m["id"].(string)
				if em == target {
					return i, id
				}
			}
			return -1, ""
		}

		switch cmd {
		case "list":
			for _, item := range clients {
				if m, ok := item.(map[string]any); ok {
					_, _ = fmt.Fprintf(out, "%s\t%s\n", m["email"], m["id"])
				}
			}
			return nil
		case "add":
			if !userNamePattern.MatchString(name) {
				return fmt.Errorf("invalid user name %q", name)
			}
			if idx, _ := findUser(name); idx >= 0 {
				return fmt.Errorf("user already exists")
			}
			id, err := newUUID()
			if err != nil {
				return err
			}
			clients = append(clients, map[string]any{"id": id, "email": name})
			raw["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"] = clients
			if err := saveCoreRaw(dir, raw); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(out, id)
			return nil
		case "remove":
			idx, _ := findUser(name)
			if idx < 0 {
				return fmt.Errorf("user not found")
			}
			clients = append(clients[:idx], clients[idx+1:]...)
			raw["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"] = clients
			return saveCoreRaw(dir, raw)
		case "link":
			idx, id := findUser(name)
			if idx < 0 || id == "" {
				return fmt.Errorf("user not found")
			}
			uri, err := shareURI(s, id, name)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(out, uri)
			return nil
		case "json":
			idx, id := findUser(name)
			if idx < 0 || id == "" {
				return fmt.Errorf("user not found")
			}
			b, err := clientConfigJSON(s, id)
			if err != nil {
				return err
			}
			_, err = out.Write(b)
			return err
		default:
			return fmt.Errorf("use list, link, json, add or remove")
		}
	})
}
