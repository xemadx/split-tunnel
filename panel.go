package main

import (
	"fmt"
	"io"
	"strings"
)

// runPanelRoute implements `panel add /connect/NAME TARGET` (use `-` on upload nodes).
func runPanelRoute(dir string, args []string, out io.Writer) error {
	if len(args) < 3 || args[0] != "add" {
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
}
