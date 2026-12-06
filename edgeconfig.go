package main

import (
	"flag"
	"fmt"
	"io"
	"net/netip"
)

const haproxyTemplate = `global
    user haproxy
    group haproxy

defaults
    mode tcp
    timeout connect 10s
    timeout client 15m
    timeout server 15m

frontend cp_public
    bind %s
    default_backend cp_origin

backend cp_origin
    server node %s
`

// runFrontConfig handles the `front-config` subcommand to emit an HAProxy TCP proxy config.
func runFrontConfig(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("front-config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "0.0.0.0:443", "local edge IP:port")
	origin := fs.String("origin", "", "private origin IP:port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := netip.ParseAddrPort(*listen); err != nil {
		return fmt.Errorf("use an explicit IP:port; put IPv6 addresses in brackets")
	}
	if _, err := netip.ParseAddrPort(*origin); err != nil {
		return fmt.Errorf("use an explicit IP:port; put IPv6 addresses in brackets")
	}
	_, err := fmt.Fprintf(out, haproxyTemplate, *listen, *origin)
	return err
}
