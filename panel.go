package main

import (
	"fmt"
	"io"
	"strings"
)

// runPanelRoute implements `panel add /connect/NAME TARGET` and `panel link /connect/NAME UUID [LABEL]`.
func runPanelRoute(dir string, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: panel add /connect/NAME TARGET (use - on upload) | panel link /connect/NAME UUID [LABEL]")
	}
	switch args[0] {
	case "add":
		if len(args) < 3 {
			return fmt.Errorf("usage: panel add /connect/NAME TARGET (use - on upload)")
		}
		path := strings.TrimSpace(args[1])
		target := strings.TrimSpace(args[2])

		return withDirLock(dir, func() error {
			s, err := loadSettings(dir)
			if err != nil {
				return err
			}
			if s.InboundRoutes == nil {
				s.InboundRoutes = make(map[string]string)
			}
			if s.Role == "upload" {
				if target != "-" {
					return fmt.Errorf("use - as target on upload node")
				}
				s.InboundRoutes[path] = ""
			} else {
				s.InboundRoutes[path] = target
			}
			if err := saveSettings(dir, s); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Registered %s -> %s\n", path, s.InboundRoutes[path])
			return nil
		})

	case "link":
		if len(args) < 3 {
			return fmt.Errorf("usage: panel link /connect/NAME UUID [LABEL]")
		}
		path := strings.TrimSpace(args[1])
		uuid := strings.TrimSpace(args[2])
		label := "panel"
		if len(args) >= 4 && strings.TrimSpace(args[3]) != "" {
			label = strings.TrimSpace(args[3])
		}
		if !validAdditionalInboundPath(path) {
			return fmt.Errorf("invalid panel path %q (must start with /connect/)", path)
		}
		if uuid == "" {
			return fmt.Errorf("missing client UUID")
		}
		s, err := loadSettings(dir)
		if err != nil {
			return err
		}
		uri, err := shareURIWithPath(s, uuid, label, path)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, uri)
		return nil

	default:
		return fmt.Errorf("usage: panel add /connect/NAME TARGET | panel link /connect/NAME UUID [LABEL]")
	}
}
