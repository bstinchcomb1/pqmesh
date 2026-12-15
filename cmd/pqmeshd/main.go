// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// pqmeshd is the pqmesh node agent.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/agent"
	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
	"github.com/bstinchcomb1/pqmesh/internal/swancfg"
	"github.com/bstinchcomb1/pqmesh/internal/version"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

const usage = `pqmeshd: pqmesh node agent

Usage:
  pqmeshd join TOKEN --name NODE [--dir DIR]   enrol with a join token (pqmesh-control authkey)
  pqmeshd keygen --dir DIR --name NODE   create an ML-DSA-87 key (FIPS provider) and a CSR
  pqmeshd render --dir DIR               print the equivalent swanctl.conf
  pqmeshd apply  --dir DIR               push DIR/netmap.json into charon once
  pqmeshd up     --dir DIR [flags]       apply, then follow the control server
  pqmeshd status --dir DIR               show peers and tunnel state
  pqmeshd install-adapter                Windows: create the pqmesh network adapter (as administrator)
  pqmeshd version

Flags for up:
  --interval 10m          long-poll period: the control server answers as soon
                          as the netmap changes, otherwise after this long with
                          a ~300-byte "no change"; idle cost on a metered link
  --keep-up SEL           dial out to these peers and keep the tunnels up
                          (node name, tag:<t> or *; repeatable). The tunnel to
                          the control node is always kept up. Use on nodes
                          behind carrier-grade NAT, which nobody can dial in to
  --dpd-delay 30s         probe a silent peer after this long (dead-peer
                          detection); longer = less data on metered links,
                          slower detection of a dead path
  --auto-endpoints        report this host's addresses to the control server
                          (checked locally every 5s, sent only when they change)
  --endpoint IP[:port]    report this endpoint (repeatable; overrides auto)
  --antispoof auto|off    install/repair the anti-spoofing rule when ESP runs
                          in userspace (default auto)
  --heal-interval 2s      how often to repair connections, the anti-spoof rule
                          and the fail-closed overlay route

Common flags:
  --dir DIR               node state directory: node.key, netmap.json
                          (default /etc/pqmesh; Windows: C:\pqmesh\etc)
  --netmap FILE           netmap JSON (default DIR/netmap.json)
  --vici URI              charon's VICI socket (default unix:///run/pqmesh/charon.vici;
                          Windows: tcp://127.0.0.1:4502)
  --control-port 8080     control API port on the control node's overlay address,
                          when the netmap does not name one (control_port)
  --no-addr               do not assign the overlay address locally (render/apply/up)
  --log-json              log as JSON lines

Environment: PQMESH_OPENSSL (OpenSSL FIPS install prefix, default
/opt/pqmesh/openssl; Windows: C:\pqmesh\openssl).
'pqmeshd <command> -h' lists every flag. See pqmeshd(8) and pqmesh(7).
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func secs(d time.Duration) string { return fmt.Sprintf("%ds", int(d.Seconds())) }

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqmeshd:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if a := os.Args[1]; a == "-h" || a == "--help" || a == "-help" || a == "help" {
		if a == "help" && len(os.Args) > 2 {
			os.Args = []string{os.Args[0], os.Args[2], "-h"}
		} else {
			fmt.Print(usage)
			return
		}
	}
	cmd := os.Args[1]
	if cmd == "version" || cmd == "--version" {
		fmt.Println(version.String("pqmeshd"))
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	fs.SetOutput(os.Stdout)
	fs.Usage = func() {
		fmt.Printf("Usage: pqmeshd %s [flags]\n\nFlags:\n", cmd)
		fs.PrintDefaults()
	}
	dir := fs.String("dir", defaultDir(), "node state directory (node.key, netmap.json)")
	name := fs.String("name", "", "node name (keygen)")
	nmPath := fs.String("netmap", "", "netmap JSON (default DIR/netmap.json)")
	uri := fs.String("vici", vici.DefaultURI, "charon VICI URI")
	start := fs.String("start-action", "trap", "child start_action: trap|start")
	interval := fs.Duration("interval", 10*time.Minute, "long-poll period (changes arrive immediately)")
	heal := fs.Duration("heal-interval", 2*time.Second, "self-heal check interval (connections, anti-spoof rule, overlay routes)")
	port := fs.Int("control-port", 8080, "control API port, when the netmap does not name one")
	noAddr := fs.Bool("no-addr", false, "do not assign the overlay IP locally")
	autoEP := fs.Bool("auto-endpoints", false, "report local addresses to the control server")
	antispoof := fs.String("antispoof", "auto", "auto|off")
	jsonLog := fs.Bool("log-json", false, "log as JSON")
	dpd := fs.Duration("dpd-delay", 30*time.Second, "dead-peer detection delay")
	// Test knobs (lab/soak.sh compresses days of key rotation into hours).
	reauth := fs.Duration("reauth-time", 4*time.Hour, "IKE re-authentication interval (testing; keep the default in production)")
	rekey := fs.Duration("rekey-time", time.Hour, "CHILD_SA rekey interval (testing; keep the default in production)")
	tokenFile := fs.String("token-file", "", "join: read the token from this file")
	force := fs.Bool("force", false, "join: enrol again although DIR/netmap.json exists")
	var eps, keepUp multi
	fs.Var(&eps, "endpoint", "endpoint to report, IP[:port] (repeatable)")
	fs.Var(&keepUp, "keep-up", "peers to keep tunnels up to: name, tag:<t> or * (repeatable)")
	// "join TOKEN --name N": the flag package stops at the first non-flag
	// argument, so move a leading token behind the flags.
	rest := os.Args[2:]
	if cmd == "join" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		rest = append(append([]string{}, rest[1:]...), rest[0])
	}
	_ = fs.Parse(rest)
	if *nmPath == "" {
		*nmPath = filepath.Join(*dir, "netmap.json")
	}
	var h slog.Handler = slog.NewTextHandler(os.Stderr, nil)
	if *jsonLog {
		h = slog.NewJSONHandler(os.Stderr, nil)
	}
	log := slog.New(h)
	slog.SetDefault(log)

	a := &agent.Agent{VICI: *uri, KeyPath: filepath.Join(*dir, "node.key"),
		Opts: swancfg.Options{StartAction: *start, KeepUp: keepUp, DPDDelay: secs(*dpd),
			ReauthTime: secs(*reauth), ChildRekeyTime: secs(*rekey),
			// kernel-wfp keeps a trap's block filter in front of the SA
			NoTrap: runtime.GOOS == "windows"}, Log: log}

	switch cmd {
	case "keygen":
		if *name == "" {
			die(fmt.Errorf("--name is required"))
		}
		die(os.MkdirAll(*dir, 0o700))
		key, csr := filepath.Join(*dir, "node.key"), filepath.Join(*dir, "node.csr")
		if _, err := os.Stat(key); err == nil {
			die(fmt.Errorf("%s already exists; refusing to overwrite a node key", key))
		}
		t := ossl.Default()
		die(t.GenMLDSA87(key))
		die(t.CSR(key, "/CN="+*name, csr))
		fmt.Fprintf(os.Stderr, "wrote %s (ML-DSA-87, mode 0600) and %s; send the CSR to your control admin\n", key, csr)
	case "join":
		// the token: first argument, --token-file, or PQMESH_JOIN_TOKEN
		tokStr := os.Getenv("PQMESH_JOIN_TOKEN")
		if *tokenFile != "" {
			b, err := os.ReadFile(*tokenFile)
			die(err)
			tokStr = string(b)
		}
		if fs.NArg() > 0 {
			tokStr = fs.Arg(0)
		}
		if tokStr == "" {
			die(fmt.Errorf("give the join token: pqmeshd join TOKEN --name NODE (or --token-file F, or PQMESH_JOIN_TOKEN)"))
		}
		if *name == "" {
			die(fmt.Errorf("--name is required (the device name: a-z, 0-9 and '-')"))
		}
		if _, err := os.Stat(*nmPath); err == nil && !*force {
			die(fmt.Errorf("%s exists: this device is already enrolled (--force to enrol again)", *nmPath))
		}
		tok, err := join.Parse(tokStr)
		die(err)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		m, err := join.Join(ctx, ossl.Default(), tok, *name, *dir)
		die(err)
		fmt.Fprintf(os.Stderr, "enrolled as %s (%s); CA matches the token. Start the agent: pqmeshd up --dir %s\n", m.Self.Name, m.Self.OverlayIP, *dir)
	case "install-adapter":
		die(agent.InstallAdapter())
		fmt.Printf("network adapter %q ready (Microsoft KM-TEST Loopback Adapter)\n", agent.AdapterName)
	case "render":
		m, err := netmap.Load(*nmPath)
		die(err)
		fmt.Print(swancfg.SwanctlConf(m, a.Opts))
	case "status":
		m, err := netmap.Load(*nmPath)
		die(err)
		st, err := a.Status(m)
		die(err)
		fmt.Printf("%s  %s  (netmap v%d)\n\n", m.Self.Name, m.Self.OverlayIP, m.Version)
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PEER\tOVERLAY\tSTATE\tENDPOINT\tUP\tRX/TX BYTES\tALGORITHMS")
		for _, p := range st {
			up := "-"
			if p.Established > 0 {
				up = p.Established.String()
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s/%s\t%s\n", p.Name, p.Overlay, p.State, p.Endpoint, up, p.BytesIn, p.BytesOut, p.Algorithms)
		}
		tw.Flush()
	case "apply", "up":
		m, err := netmap.Load(*nmPath)
		die(err)
		if !*noAddr {
			die(agent.EnsureOverlay(m))
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		// charon may still be starting (boot, or both services restarted
		// together): wait for its VICI socket instead of exiting.
		wait := 30 * time.Second
		if cmd == "up" {
			wait = 5 * time.Minute
		}
		die(applyWhenReady(ctx, a, m, wait, log))
		if cmd == "apply" {
			return
		}
		run(ctx, a, m, *nmPath, *port, *interval, *heal, *antispoof, *autoEP, eps, log)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// applyWhenReady applies the netmap, retrying while charon's VICI socket is
// not there yet.
func applyWhenReady(ctx context.Context, a *agent.Agent, m *netmap.NetMap, wait time.Duration, log *slog.Logger) error {
	deadline := time.Now().Add(wait)
	for logged := false; ; {
		err := a.Apply(m)
		if err == nil || !vici.IsUnavailable(err) || time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		if !logged {
			log.Info("waiting for charon", "vici", a.VICI, "err", err)
			logged = true
		}
		sleep(ctx, 500*time.Millisecond)
	}
}

func run(ctx context.Context, a *agent.Agent, m *netmap.NetMap, nmPath string, port int,
	interval, heal time.Duration, antispoof string, autoEP bool, eps []string, log *slog.Logger) {
	cur := make(chan *netmap.NetMap, 1)
	go healLoop(ctx, a, m, cur, heal, antispoof, log)
	if len(eps) > 0 || autoEP {
		go endpointLoop(ctx, m, port, eps, autoEP, log)
	}

	// Follow the control server by long-polling: one request is held open
	// until the netmap changes or `interval` passes. Errors back off from 2s
	// to 1 minute so a node on a dead link does not hammer it.
	backoff := time.Duration(0)
	for ctx.Err() == nil {
		began := time.Now()
		nm, err := agent.Fetch(ctx, m, port, interval)
		switch {
		case ctx.Err() != nil:
		case err != nil:
			backoff = min(max(2*backoff, 2*time.Second), time.Minute)
			log.Warn("fetch netmap", "err", err, "retry_in", backoff.String())
			sleep(ctx, backoff)
			continue
		case nm == nil: // not modified
		case nm.Version != m.Version:
			if err := a.Apply(nm); err != nil {
				log.Error("apply", "version", nm.Version, "err", err)
				sleep(ctx, 5*time.Second)
				continue
			}
			if b, err := json.MarshalIndent(nm, "", "  "); err == nil {
				tmp := nmPath + ".tmp"
				if os.WriteFile(tmp, b, 0o600) == nil {
					_ = os.Rename(tmp, nmPath)
				}
			}
			m = nm
			select { // hand the new netmap to the heal loop
			case <-cur:
			default:
			}
			cur <- nm
		}
		backoff = 0
		if time.Since(began) < time.Second { // never spin, whatever the server does
			sleep(ctx, time.Second)
		}
	}
	log.Info("shutting down; tunnels stay up until charon stops")
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// endpointLoop reports where this node can be reached. The check is local
// (interface addresses, every 5s); the control server only hears about it
// when the answer changes, e.g. after a failover to the cellular modem.
func endpointLoop(ctx context.Context, m *netmap.NetMap, port int, eps []string, autoEP bool, log *slog.Logger) {
	var reported []string
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		want := eps
		if len(want) == 0 && autoEP {
			want = agent.LocalEndpoints(m.OverlayCIDR)
		}
		if len(want) > 0 && strings.Join(want, ",") != strings.Join(reported, ",") {
			if err := agent.ReportEndpoints(ctx, m, port, want); err != nil {
				log.Warn("report endpoints", "err", err)
			} else {
				log.Info("reported endpoints", "endpoints", want)
				reported = want
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// healLoop runs independently of the (possibly slow) control server: it
// restores what local events can break, within one heal interval.
func healLoop(ctx context.Context, a *agent.Agent, m *netmap.NetMap, cur <-chan *netmap.NetMap,
	every time.Duration, antispoof string, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for first := true; ; first = false {
		if !first { // the first pass runs at once: anti-spoof rule, kept-up tunnels
			select {
			case <-ctx.Done():
				return
			case nm := <-cur:
				m = nm
			case <-t.C:
			}
		}
		if miss, err := a.Missing(m); err != nil {
			log.Warn("check charon", "err", err)
		} else if len(miss) > 0 {
			log.Warn("charon is missing connections; re-applying", "missing", miss)
			if err := a.Apply(m); err != nil {
				log.Error("re-apply", "err", err)
			}
		}
		if started, err := a.EnsureUp(m); err != nil {
			log.Warn("keep-up", "err", err)
		} else if len(started) > 0 {
			log.Info("dialling always-on tunnels", "conns", started)
		}
		if err := agent.EnsureOverlay(m); err != nil {
			log.Error("overlay address/routes", "err", err)
		}
		if changed, err := agent.EnsureRouter(m); err != nil {
			log.Error("subnet router", "err", err)
		} else if changed {
			log.Info("subnet router: forwarding and masquerading updated", "routes", fmt.Sprint(m.Self.Routes))
		}
		if antispoof == "auto" {
			if lib, err := a.UsesLibipsec(); err == nil && lib {
				if added, err := agent.EnsureAntiSpoof(m.OverlayCIDR); err != nil {
					log.Error("anti-spoof rule", "err", err)
				} else if added && first {
					log.Info("anti-spoof rule installed", "overlay", m.OverlayCIDR.String())
				} else if added {
					log.Warn("anti-spoof rule was missing (firewall reload?); reinstalled", "overlay", m.OverlayCIDR.String())
				}
			}
		}
	}
}

func defaultDir() string {
	if runtime.GOOS == "windows" {
		return `C:\pqmesh\etc`
	}
	return "/etc/pqmesh"
}
