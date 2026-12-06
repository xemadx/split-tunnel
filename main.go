package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func runStatus(dir string, out io.Writer) error {
	s, err := loadSettings(dir)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + s.Admin + "/status")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status: %s", resp.Status)
	}
	_, err = io.Copy(out, resp.Body)
	return err
}

func runMenu(dir string, in io.Reader, out io.Writer) error {
	r := bufio.NewReader(in)
	for {
		_, _ = fmt.Fprintf(out, "\n\x1b[1;36mSPLIT  /  TUNNEL\x1b[0m    %s\n", versionString)
		_, _ = fmt.Fprintln(out, `
  -- SETUP ---------------------------------
  [1]  Create node pair
  [8]  Connect a panel inbound

  -- USERS ---------------------------------
  [3]  List users          [4]  Get user link
  [5]  Add user            [6]  Remove user

  -- STATUS --------------------------------
  [2]  Node status         [7]  Host capacity
  [0]  Exit`)
		choice, err := askPrompt(r, out, "Select", "")
		if err != nil {
			return err
		}
		switch choice {
		case "0":
			return nil
		case "1":
			if err := runInit(nil, r, out); err != nil {
				_, _ = fmt.Fprintln(out, "Error:", err)
			}
		case "2":
			if err := runStatus(dir, out); err != nil {
				_, _ = fmt.Fprintln(out, "Error:", err)
			}
		case "3":
			if err := runUserCmd(dir, []string{"list"}, out); err != nil {
				_, _ = fmt.Fprintln(out, "Error:", err)
			}
		case "4":
			name, err := askPrompt(r, out, "User name", "")
			if err == nil {
				if err := runUserCmd(dir, []string{"link", name}, out); err != nil {
					_, _ = fmt.Fprintln(out, "Error:", err)
				}
			}
		case "5":
			name, err := askPrompt(r, out, "User name", "")
			if err == nil {
				if err := runUserCmd(dir, []string{"add", name}, out); err != nil {
					_, _ = fmt.Fprintln(out, "Error:", err)
				}
			}
		case "6":
			name, err := askPrompt(r, out, "User name", "")
			if err == nil {
				if err := runUserCmd(dir, []string{"remove", name}, out); err != nil {
					_, _ = fmt.Fprintln(out, "Error:", err)
				}
			}
		case "7":
			b, _ := writeJSONBytes(measureCapacity(0))
			_, _ = out.Write(b)
		case "8":
			p, err := askPrompt(r, out, "Inbound path (e.g. /connect/panel)", "")
			if err != nil {
				return err
			}
			t, err := askPrompt(r, out, "Target (127.0.0.1:19101 on exit, or - on upload)", "")
			if err != nil {
				return err
			}
			if err := runPanelRoute(dir, []string{"add", p, t}, out); err != nil {
				_, _ = fmt.Fprintln(out, "Error:", err)
			}
		default:
			_, _ = fmt.Fprintln(out, "Invalid option.")
		}
	}
}

func printHelp(out io.Writer) {
	_, _ = fmt.Fprintf(out, `Split Tunnel %s

Usage:
  split-tunnel init [--upload host:port --download host:port --download-name name --backhaul host:port --out DIR]
  split-tunnel cert issue -domain example.org [-out DIR] [-http :80] | cert renew -domain example.org | cert check -cert FILE
  split-tunnel menu | capacity | status | serve | version
  split-tunnel panel add /connect/NAME TARGET (use - on upload) | panel link /connect/NAME UUID [LABEL]
  split-tunnel user list | user add NAME | user remove NAME | user link NAME | user json NAME
  split-tunnel front-config [-listen 0.0.0.0:443] -origin IP:PORT
  split-tunnel fixture [-listen addr] | bench -target https://host/sample [-parallel 4 -mib 16]

CP_TUNNEL_DIR selects node folder (default %s).
`, versionString, defaultDir)
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	dir := configDir()
	if len(args) == 0 {
		return runMenu(dir, in, out)
	}
	cmd := strings.TrimSpace(args[0])
	rest := args[1:]

	switch cmd {
	case "init":
		return runInit(rest, in, out)
	case "cert":
		return runCertCmd(ctx, rest, out)
	case "serve":
		return runServe(ctx, dir, out)
	case "menu":
		return runMenu(dir, in, out)
	case "panel":
		return runPanelRoute(dir, rest, out)
	case "user":
		return runUserCmd(dir, rest, out)
	case "status":
		return runStatus(dir, out)
	case "capacity":
		maxS := 0
		if s, err := loadSettings(dir); err == nil {
			maxS = s.MaxStreams
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(measureCapacity(maxS))
	case "front-config":
		return runFrontConfig(rest, out)
	case "fixture":
		return runFixture(ctx, rest, out)
	case "bench":
		return runBench(ctx, rest, out)
	case "version":
		_, _ = fmt.Fprintln(out, versionString)
		return nil
	case "help", "-h", "--help":
		printHelp(out)
		return nil
	default:
		return fmt.Errorf("unknown command; run split-tunnel help")
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Split Tunnel: %v\n", err)
		os.Exit(1)
	}
}
