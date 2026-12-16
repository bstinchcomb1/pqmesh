// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// pqmesh-control is the coordination server for a pqmesh network.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/control"
	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
	"github.com/bstinchcomb1/pqmesh/internal/sso"
	"github.com/bstinchcomb1/pqmesh/internal/version"
)

const overview = `pqmesh-control: coordination server for a pqmesh network

Usage: pqmesh-control <command> [flags]      pqmesh-control help <command>

Set up and enrol
  init       create the ML-DSA-87 root CA and the control node
  authkey    join tokens: devices enrol themselves (pqmeshd join <token>)
  login-link the link for enrolling by signing in with the browser (pqmeshd login <link>)
  sign       enrol a device from its CSR (pqmeshd keygen)
  renew      re-issue device certificates (serve does this 30 days ahead)
  remove     remove a device and revoke its certificates; peers drop it within seconds
  revoke     revoke one older certificate by serial
  revoked    list revoked certificates (the CRL)
  ca-key     encrypt the CA key at rest
  ca-rollover replace the root CA without re-enrolling devices
  devices    list devices (alias: nodes)
  netmap     print the netmap a device receives

Users, groups and access (deny by default)
  user       create, update, list and remove users; change a user's groups
  group      create, list and remove groups; add and remove members
  device     set a device's owner, device groups (tags) and routed networks
  acl        add, list and remove access rules (whole pairs, services: --port tcp/22,
             or networks behind a subnet router: --dst 10.1.0.0/24)
  dns        split DNS: internal domains answered by their own servers
  access     show what each device can reach
  import     apply a JSON directory (groups, users, devices, rules) atomically
  export     print the directory as JSON
  sso        single sign-on for the web UI: OIDC or SAML (e.g. Shibboleth)
  audit      show the audit log

Run
  serve      the control API (inside the mesh) and the admin web UI
  version    print the version

Every command takes --state DIR (default /var/lib/pqmesh-control).
See pqmesh-control(8) for the full reference.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

// command is one subcommand: its synopsis, help text and implementation.
type command struct {
	name, args, summary, help string
	run                       func(c *cli) error
}

// cli is the per-invocation context: parsed common flags and helpers.
type cli struct {
	fs    *flag.FlagSet
	state *string
	json  *bool
	tool  ossl.Tool
}

func (c *cli) open() *control.State {
	s, err := control.Open(*c.state, c.tool)
	die(err)
	return s
}

func (c *cli) parse(args []string) { _ = c.fs.Parse(args) }

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	die(enc.Encode(v))
}

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqmesh-control:", err)
		os.Exit(1)
	}
}

func usagef(format string, a ...any) error { return fmt.Errorf(format, a...) }

var commands []*command

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Print(overview)
		if len(os.Args) < 2 {
			os.Exit(2)
		}
		return
	}
	name := os.Args[1]
	switch name {
	case "version", "--version":
		fmt.Println(version.String("pqmesh-control"))
		return
	case "help":
		if len(os.Args) < 3 {
			fmt.Print(overview)
			return
		}
		name = os.Args[2]
		os.Args = []string{os.Args[0], name, "-h"}
	case "nodes":
		name = "devices"
	}
	for _, cmd := range commands {
		if cmd.name != name {
			continue
		}
		c := &cli{fs: flag.NewFlagSet(cmd.name, flag.ExitOnError), tool: ossl.Default()}
		c.state = c.fs.String("state", "/var/lib/pqmesh-control", "state directory")
		c.fs.Usage = func() {
			fmt.Fprintf(c.fs.Output(), "Usage: pqmesh-control %s %s\n\n%s\n", cmd.name, cmd.args, cmd.summary)
			if cmd.help != "" {
				fmt.Fprintf(c.fs.Output(), "\n%s\n", strings.TrimRight(cmd.help, "\n"))
			}
			fmt.Fprintln(c.fs.Output(), "\nFlags:")
			c.fs.PrintDefaults()
		}
		c.fs.SetOutput(os.Stdout)
		die(cmd.run(c))
		return
	}
	fmt.Fprintf(os.Stderr, "pqmesh-control: unknown command %q\n\n%s", name, overview)
	os.Exit(2)
}

func args() []string { return os.Args[2:] }

func init() {
	commands = []*command{
		{name: "init", args: "--endpoint IP[:port] [--name control] [--cidr 100.96.0.0/12] [--org NAME] [--control-port 8080]",
			summary: "Create the state directory, the ML-DSA-87 root CA and the control node.",
			help: `The control node's key and netmap are written to DIR/self/. Install them as
/etc/pqmesh/{node.key,netmap.json} on the control host.

Example:
  pqmesh-control init --name control --endpoint 203.0.113.10 --org acme`,
			run: cmdInit},
		{name: "authkey", args: "--create [--tag tag:t]... [--owner USER] [--reusable] [--expires 24h] [--description TEXT] [--endpoint HOST:PORT] | --list [--json] | --revoke ID",
			summary: "Join tokens: a device runs 'pqmeshd join <token> --name NAME' and is enrolled.",
			help: `--create prints a token (once; it is not stored). A device that presents it is
enrolled with the given device groups and owner. Single-use unless --reusable;
valid for --expires (default 24h). The token holds the control node's join
address (its first endpoint, TCP 7444; or --endpoint), the CA's fingerprint and a
one-time ML-DSA-87 key that signs the device's request: the control node keeps
only the public half, and the device checks the CA it receives against the
fingerprint. 'serve' answers joins on --join-listen (default :7444).

Examples:
  pqmesh-control authkey --create --tag tag:opengear --expires 1h
  pqmesh-control authkey --create --owner alice --reusable --expires 168h --description "alice's laptops"
  pqmesh-control authkey --list
  pqmesh-control authkey --revoke 3f2a9c1e0b7d4a55`,
			run: cmdAuthKey},
		{name: "login-link", args: "[--endpoint HOST:PORT]",
			summary: "Print the sign-in link people paste into pqmesh to enrol by signing in with the browser.",
			help: `The link names the control node's join address (its first endpoint, TCP 7444;
or --endpoint) and pins the CA and the control node's key. It holds no secret:
put it on your intranet or in installers. Turn sign-in on first with
'pqmesh-control sso oidc ...' and 'pqmesh-control sso device-login --on'.
People in a mapped IdP group can then enrol their devices themselves:
  pqmeshd login <link>         (or paste it into the pqmesh app)`,
			run: cmdLoginLink},
		{name: "sign", args: "--csr FILE --name DEVICE [--endpoint IP[:port]]... [--tag tag:t]... [--owner USER] [--ike-port N]",
			summary: "Enrol a device: check its CSR is ML-DSA-87, assign an overlay address, issue its certificate.",
			help: `Writes DIR/issued/DEVICE.netmap.json, the bundle to install on the device as
/etc/pqmesh/netmap.json (or the Docker volume's netmap.json).

Leave out --endpoint for devices nobody can dial (behind carrier NAT): they dial out.

Example:
  pqmesh-control sign --csr og-site42.csr --name og-site42 --tag tag:opengear --ike-port 4511`,
			run: cmdSign},
		{name: "renew", args: "--name DEVICE | --due DURATION",
			summary: "Re-issue device certificates for the same key (serve does this 30 days before expiry).",
			run:     cmdRenew},
		{name: "revoke", args: "--serial HEX [--reason keyCompromise]",
			summary: "Revoke one certificate (an older one of a device; to cut a device off, use remove).", run: cmdRevoke},
		{name: "revoked", args: "[--json]", summary: "List revoked certificates and the CRL number.", run: cmdRevoked},
		{name: "ca-rollover", args: "[--start | --reissue | --finish [--force]]",
			summary: "Replace the root CA without re-enrolling devices; with no flags, show progress.",
			help: `Three steps, each waiting for the devices to catch up (the control server
records which CA and certificate each device holds when it polls):

  --start    create a new ML-DSA-87 CA; every device trusts it alongside the old one
  --reissue  re-issue every device certificate under the new CA, for the key the
             device already has; devices fetch theirs within seconds
  --finish   the new CA becomes the only one; agents switch their pinned CA to it
             (they accept a CA change only to the CA announced at --start)

finish refuses while a device lacks its new certificate (it could no longer
authenticate and would have to be enrolled again); --force overrides.

Examples:
  pqmesh-control ca-rollover --start
  pqmesh-control ca-rollover            # every device: TRUSTS NEW CA yes
  pqmesh-control ca-rollover --reissue
  pqmesh-control ca-rollover            # every device: HAS CURRENT CERT yes
  pqmesh-control ca-rollover --finish`,
			run: cmdCARollover},
		{name: "ca-key", args: "[--encrypt | --decrypt] --pass-file FILE",
			summary: "Encrypt the CA key at rest (or decrypt it); with no flags, show whether it is encrypted.",
			help: `The CA key signs every device certificate and CRL. Encrypted, a copy of the state
directory (a backup, a stolen disk) is useless without the passphrase. The key is
re-written as PKCS#8 with AES-256-CBC under PBKDF2-HMAC-SHA-512 (600 000
iterations), in the FIPS provider.

Afterwards every command that signs needs the passphrase file in
PQMESH_CA_PASS_FILE: sign, renew, remove, revoke, and serve (renewals, CRLs).
With systemd, keep the passphrase in an encrypted credential:
  systemd-creds encrypt --name=ca-pass pass.txt /etc/pqmesh/ca-pass.cred
  # pqmesh-control.service drop-in:
  LoadCredentialEncrypted=ca-pass:/etc/pqmesh/ca-pass.cred
  Environment=PQMESH_CA_PASS_FILE=%d/ca-pass

Examples:
  head -c 32 /dev/urandom | base64 > /root/ca-pass.txt
  pqmesh-control ca-key --encrypt --pass-file /root/ca-pass.txt
  pqmesh-control ca-key`,
			run: cmdCAKey},
		{name: "remove", args: "--name DEVICE",
			summary: "Remove a device. Peers terminate and unload its tunnels within seconds.",
			run:     cmdRemove},
		{name: "devices", args: "[--json]", summary: "List enrolled devices.", run: cmdDevices},
		{name: "dns", args: "--domain DOMAIN --server IP... | --domain DOMAIN --remove | --list [--json]",
			summary: "Split DNS: send queries for an internal domain to its own DNS servers.",
			help: `Mesh devices resolve names in DOMAIN (and below) with these servers, through
the tunnel, so internal names give internal addresses (behind a subnet router)
and the services' own certificates match. Other names use the normal resolver.
A device only gets a domain whose servers it can reach (a rule allows the
network or device they are on). Windows: NRPT rules; Linux with
systemd-resolved: per-link DNS.

Example:
  pqmesh-control dns --domain corp.example.com --server 10.1.0.53 --server 10.1.0.54`,
			run: cmdDNS},
		{name: "netmap", args: "--node DEVICE", summary: "Print the netmap DEVICE receives (JSON).", run: cmdNetmap},
		{name: "user", args: "--list [--json] | --name USER [--email E] [--group group:g]... | --name USER --add-group g | --remove-group g | --remove | --show",
			summary: "Manage users. A user owns devices; their groups decide what those devices can reach.",
			help: `--group sets the user's groups (replacing them); --add-group and --remove-group
change them one at a time. Groups must exist (pqmesh-control group --name ...).

Examples:
  pqmesh-control user --name alice --email alice@example.com --group group:netops
  pqmesh-control user --name alice --add-group group:admins
  pqmesh-control user --list --json`,
			run: cmdUser},
		{name: "group", args: "--list [--json] | --name GROUP [--description TEXT] [--add-user U]... [--remove-user U]... | --name GROUP --remove | --show",
			summary: "Manage user groups (group:x) and describe device groups (tag:x).",
			help: `Examples:
  pqmesh-control group --name group:netops --description "network operations"
  pqmesh-control group --name group:netops --add-user alice --add-user bob
  pqmesh-control group --name group:netops --remove-user bob
  pqmesh-control group --name tag:opengear --description "console servers"`,
			run: cmdGroup},
		{name: "device", args: "--name DEVICE [--owner USER|-] [--tag tag:t]... [--add-tag t] [--remove-tag t] [--route NET|-]... [--add-route NET] [--remove-route NET] [--endpoint IP[:port]|-]...",
			summary: "Set a device's owner, device groups and routed networks. With no changes, show the device.",
			help: `--route makes the device a subnet router: mesh devices that a rule allows can
reach the networks behind it (e.g. the LAN behind a site's appliance) as if they
were there, with the real host names and certificates, no proxy and no port
forwarding. A route is granted only by a rule whose --dst names the network:

  pqmesh-control device --name og-site42 --route 10.42.0.0/24
  pqmesh-control acl --src group:netops --dst 10.42.0.0/24
  pqmesh-control dns --domain site42.example.com --server 10.42.0.53

The router forwards and masquerades the traffic (Linux and the Docker image;
see docs/ROUTES.md).

--endpoint sets where peers dial the device (IP or IP:port; replaces the list),
e.g. the control node's new public or Kubernetes load-balancer address:

  pqmesh-control device --name control --endpoint 203.0.113.10`,
			run: cmdDevice},
		{name: "acl", args: "--src SEL... --dst SEL... [--port SVC...] [--rule-name TEXT] | --list [--json] | --remove-rule N | --clear",
			summary: "Manage access rules. Access is deny-by-default: devices reach only the control node until a rule allows a pair.",
			help: `Selectors: * (everything), a device name, tag:<t> (device group), user:<u> (devices
user u owns), group:<g> (devices owned by members of user group g).

A rule without --port lets the pair exchange anything, in both directions. With
--port it is one-way and service-specific: --src may open those services on --dst
(tcp/22, udp/161, tcp/8000-8100, tcp for every TCP port, icmp), replies flow back,
and nothing else passes. The IPsec stacks enforce it: each service gets its own
CHILD_SA whose traffic selectors carry the ports. "* <-> *" is a full mesh.

Examples:
  pqmesh-control acl --src group:netops --dst tag:opengear --rule-name "netops to consoles"
  pqmesh-control acl --src tag:jump --dst tag:opengear --port tcp/22 --port tcp/443 --port icmp
  pqmesh-control acl --list
  pqmesh-control acl --remove-rule 2`,
			run: cmdACL},
		{name: "access", args: "[--node DEVICE] [--json]", summary: "Show what each device can reach under the current rules.", run: cmdAccess},
		{name: "import", args: "--file FILE|- [--replace-rules] [--prune-users] [--prune-groups] [--dry-run]",
			summary: "Apply a JSON directory (groups, users, devices, rules) in one atomic change.",
			help: `The format is what 'export' prints:
  {"groups":  [{"name": "group:netops", "description": "..."}],
   "users":   [{"name": "alice", "email": "alice@example.com", "groups": ["group:netops"]}],
   "devices": [{"name": "alice-laptop", "owner": "alice", "tags": ["tag:admin-laptop"]}],
   "rules":   [{"name": "netops to consoles", "src": ["group:netops"], "dst": ["tag:opengear"]}]}

Groups and users are created or updated; devices (already enrolled) get their owner and
device groups; rules are added unless an identical one exists (--replace-rules replaces
all rules). Nothing changes if any entry is invalid.`,
			run: cmdImport},
		{name: "export", args: "[--file FILE]", summary: "Print the directory (groups, users, devices, rules) as JSON.", run: cmdExport},
		{name: "sso", args: "show | oidc ... | saml ... | map ... | unmap ... | set ... | sp-metadata | off", summary: "Configure single sign-on for the admin web UI (OIDC or SAML 2.0).", help: ssoHelp, run: cmdSSO},
		{name: "audit", args: "[--tail N]", summary: "Show the audit log (every change from the CLI, the web UI and SSO logins).", run: cmdAudit},
		{name: "serve", args: "[--port N] [--renew-before 720h] [--admin-listen ADDR] [--admin-user U] [--admin-password-file F] [--join-listen ADDR] [--web-ui=false]",
			summary: "Serve the control API on the control node's overlay address, and the admin web UI.",
			help: `The API and the web UI listen on the control node's overlay address, i.e. inside the
CNSA 2.0 tunnels. The web UI also listens on --admin-listen (default 127.0.0.1:8081):
  - without an admin password, loopback only and open to anyone with a shell on this host;
  - with PQMESH_ADMIN_PASSWORD (or --admin-password-file / PQMESH_ADMIN_PASSWORD_FILE) set,
    it asks for the local admin's username (--admin-user, default admin) and password,
    and may listen on any address, e.g. 0.0.0.0:8081 behind a Kubernetes Ingress.
PQMESH_WEB_UI=off (or --web-ui=false) turns the web UI and its API off.
All environment variables: docs/CONFIGURATION.md.`,
			run: cmdServe},
	}
}

func cmdInit(c *cli) error {
	name := c.fs.String("name", "control", "control node name")
	cidr := c.fs.String("cidr", "100.96.0.0/12", "overlay CIDR")
	org := c.fs.String("org", "pqmesh", "organization (certificate O=)")
	ikePort := c.fs.Int("ike-port", 0, "UDP port the control node's charon accepts IKE on, NAT-T style (0 = 500/4500)")
	apiPort := c.fs.Int("control-port", control.DefaultControlPort, "TCP port of the control API on the control overlay address")
	var eps multi
	c.fs.Var(&eps, "endpoint", "public underlay endpoint IP[:port] (repeatable)")
	c.parse(args())
	p, err := netip.ParsePrefix(*cidr)
	if err != nil {
		return err
	}
	s, err := control.Init(*c.state, *org, *name, p, eps, *ikePort, c.tool)
	if err != nil {
		return err
	}
	if *apiPort != control.DefaultControlPort {
		if err := s.SetControlPort(*apiPort); err != nil {
			return err
		}
	}
	m, err := s.NetMapFor(*name)
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(*c.state, "self", "netmap.json"), m); err != nil {
		return err
	}
	s.Audit("cli", "init", map[string]any{"control": *name, "org": *org})
	fmt.Printf("initialised %s: ML-DSA-87 root CA + control node %q at %s\n", *c.state, *name, m.Self.OverlayIP)
	fmt.Printf("control node files: %s/self/{node.key,netmap.json}\n", *c.state)
	fmt.Println("access is deny-by-default: add rules with 'pqmesh-control acl' or the web UI")
	return nil
}

func cmdSign(c *cli) error {
	csr := c.fs.String("csr", "", "device CSR (PEM, from pqmeshd keygen)")
	name := c.fs.String("name", "", "device name")
	owner := c.fs.String("owner", "", "owning user (optional)")
	ikePort := c.fs.Int("ike-port", 0, "UDP port the device's charon accepts IKE on, NAT-T style (0 = 500/4500)")
	var eps, tags multi
	c.fs.Var(&eps, "endpoint", "underlay endpoint IP[:port] where peers can reach it (repeatable)")
	c.fs.Var(&tags, "tag", "device group, tag:<name> (repeatable)")
	c.parse(args())
	if *csr == "" || *name == "" {
		return usagef("sign needs --csr and --name")
	}
	s := c.open()
	n, err := s.Sign(*csr, *name, eps, tags, *ikePort)
	if err != nil {
		return err
	}
	if *owner != "" {
		if err := s.SetDevice(n.Name, *owner, n.Tags); err != nil {
			return err
		}
	}
	m, err := s.NetMapFor(n.Name)
	if err != nil {
		return err
	}
	out := filepath.Join(*c.state, "issued", n.Name+".netmap.json")
	if err := writeJSON(out, m); err != nil {
		return err
	}
	s.Audit("cli", "sign", map[string]any{"device": n.Name, "overlay": n.OverlayIP.String(), "tags": tags, "owner": *owner})
	fmt.Printf("issued %s overlay=%s\nbundle: %s  (install on the device as /etc/pqmesh/netmap.json)\n", n.Name, n.OverlayIP, out)
	return nil
}

func cmdRenew(c *cli) error {
	name := c.fs.String("name", "", "device to renew")
	due := c.fs.Duration("due", 0, "renew every certificate that expires within this long (e.g. 720h)")
	c.parse(args())
	s := c.open()
	switch {
	case *name != "":
		if err := s.Renew(*name); err != nil {
			return err
		}
		s.Audit("cli", "renew", map[string]string{"device": *name})
		fmt.Printf("renewed %s: its agent picks up the new certificate within seconds\n", *name)
	case *due > 0:
		done, err := s.RenewDue(*due)
		if err != nil {
			return err
		}
		s.Audit("cli", "renew", map[string]any{"devices": done})
		fmt.Printf("renewed %d certificates: %s\n", len(done), strings.Join(done, " "))
	default:
		return usagef("renew needs --name DEVICE or --due DURATION")
	}
	return nil
}

func cmdRemove(c *cli) error {
	name := c.fs.String("name", "", "device to remove")
	c.parse(args())
	if *name == "" {
		return usagef("remove needs --name")
	}
	s := c.open()
	if err := s.Remove(*name); err != nil {
		return err
	}
	s.Audit("cli", "remove-device", map[string]string{"device": *name})
	fmt.Printf("removed %s and revoked its certificates: peers drop its connection and load the new CRL within seconds\n", *name)
	return nil
}

func cmdCAKey(c *cli) error {
	encrypt := c.fs.Bool("encrypt", false, "encrypt the CA key with the passphrase in --pass-file")
	decrypt := c.fs.Bool("decrypt", false, "store the CA key in the clear again")
	pass := c.fs.String("pass-file", "", "file whose first line is the passphrase (at least 16 characters)")
	c.parse(args())
	s := c.open()
	key := filepath.Join(*c.state, "ca.key")
	if !*encrypt && !*decrypt {
		if ossl.KeyEncrypted(key) {
			fmt.Printf("%s: encrypted (PKCS#8, AES-256-CBC, PBKDF2-HMAC-SHA-512)\n", key)
			if c.tool.CAPassFile == "" {
				fmt.Println("PQMESH_CA_PASS_FILE is not set: signing, renewal and CRLs will fail until it is")
			}
		} else {
			fmt.Printf("%s: not encrypted (protected by file permissions only)\n", key)
		}
		return nil
	}
	if *encrypt == *decrypt {
		return usagef("ca-key: --encrypt or --decrypt, not both")
	}
	if *pass == "" {
		return usagef("ca-key needs --pass-file")
	}
	if err := s.EncryptCAKey(*pass, *decrypt); err != nil {
		return err
	}
	action := map[bool]string{true: "decrypt-ca-key", false: "encrypt-ca-key"}[*decrypt]
	s.Audit("cli", action, nil)
	if *decrypt {
		fmt.Println("CA key decrypted. Unset PQMESH_CA_PASS_FILE.")
	} else {
		fmt.Printf("CA key encrypted. Every command that signs (sign, renew, remove, revoke, serve)\n"+
			"now needs PQMESH_CA_PASS_FILE=%s, or the passphrase in another file. Keep a copy of\n"+
			"the passphrase apart from backups of %s.\n", *pass, *c.state)
	}
	return nil
}

func cmdCARollover(c *cli) error {
	start := c.fs.Bool("start", false, "step 1: create the new CA and distribute it as a second trusted CA")
	reissue := c.fs.Bool("reissue", false, "step 2: re-issue every device certificate under the new CA")
	finish := c.fs.Bool("finish", false, "step 3: make the new CA the only CA")
	force := c.fs.Bool("force", false, "finish even if some devices are behind (they must then be enrolled again)")
	c.json = c.fs.Bool("json", false, "JSON output (status)")
	c.parse(args())
	s := c.open()
	n := 0
	for _, b := range []bool{*start, *reissue, *finish} {
		if b {
			n++
		}
	}
	if n > 1 {
		return usagef("ca-rollover: one step at a time")
	}
	switch {
	case *start:
		if err := s.RolloverStart(); err != nil {
			return err
		}
		s.Audit("cli", "ca-rollover-start", nil)
		fmt.Println("new CA created and sent to every device as a second trusted CA.")
		fmt.Println("next: wait until 'pqmesh-control ca-rollover' shows every device trusts it, then --reissue")
		return nil
	case *reissue:
		if err := s.RolloverReissue(); err != nil {
			return err
		}
		s.Audit("cli", "ca-rollover-reissue", nil)
		fmt.Println("every device certificate re-issued under the new CA; devices pick theirs up within seconds.")
		fmt.Println("next: wait until every device has its new certificate, then --finish")
		return nil
	case *finish:
		behind, err := s.RolloverFinish(*force)
		if err != nil {
			return err
		}
		s.Audit("cli", "ca-rollover-finish", map[string]any{"behind": behind})
		fmt.Println("the new CA is now the only CA; the old CA key and certificate are in retired/ (delete the key once you are sure).")
		if len(behind) > 0 {
			fmt.Printf("enrol these devices again: %s\n", strings.Join(behind, " "))
		}
		return nil
	}
	p := s.RolloverProgress()
	if *c.json {
		printJSON(map[string]any{"rollover": s.Rollover, "devices": p})
		return nil
	}
	if s.Rollover == nil {
		fmt.Println("no CA rollover in progress (start one with --start)")
		return nil
	}
	step := "1 of 3: distributing the new CA (next: --reissue)"
	if s.Rollover.Reissued {
		step = "2 of 3: certificates re-issued (next: --finish)"
	}
	fmt.Printf("CA rollover started %s, step %s\n\n", s.Rollover.Started.Format("2006-01-02 15:04"), step)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tTRUSTS NEW CA\tHAS CURRENT CERT\tLAST SEEN")
	yes := map[bool]string{true: "yes", false: "NO"}
	for _, d := range p {
		seen := "never"
		if !d.Seen.IsZero() {
			seen = d.Seen.Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.Name, yes[d.TrustsNew], yes[d.NewCert], seen)
	}
	return tw.Flush()
}

func cmdRevoke(c *cli) error {
	serial := c.fs.String("serial", "", "certificate serial (hex, as 'revoked' or 'openssl x509 -serial' prints it)")
	reason := c.fs.String("reason", "keyCompromise", "keyCompromise | affiliationChanged | superseded | cessationOfOperation | unspecified")
	c.parse(args())
	if *serial == "" {
		return usagef("revoke needs --serial (to revoke a whole device, use remove)")
	}
	s := c.open()
	name, err := s.RevokeSerial(*serial, *reason)
	if err != nil {
		return err
	}
	s.Audit("cli", "revoke", map[string]string{"serial": *serial, "device": name, "reason": *reason})
	fmt.Printf("revoked %s's certificate %s (%s); the new CRL reaches every device within seconds\n", name, *serial, *reason)
	return nil
}

func cmdRevoked(c *cli) error {
	c.json = c.fs.Bool("json", false, "JSON output")
	c.parse(args())
	s := c.open()
	if *c.json {
		printJSON(map[string]any{"crl_number": s.CRLNumber, "revoked": s.Revoked, "issued": s.Issued})
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tSERIAL\tREVOKED\tREASON\tEXPIRES")
	for _, r := range s.Revoked {
		exp := "-"
		if !r.NotAfter.IsZero() {
			exp = r.NotAfter.Format("2006-01-02")
			if r.NotAfter.Before(time.Now()) {
				exp += " (expired, off the CRL)"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Name, dash(r.Serial), r.At.Format("2006-01-02 15:04"), dash(r.Reason), exp)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Printf("CRL number %d, %s\n", s.CRLNumber, filepath.Join(*c.state, "crl.pem"))
	return nil
}

func cmdDevices(c *cli) error {
	c.json = c.fs.Bool("json", false, "JSON output")
	c.parse(args())
	s := c.open()
	if *c.json {
		printJSON(s.Export().Devices)
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tOVERLAY\tOWNER\tENDPOINTS\tIKE PORT\tTAGS\tROUTES")
	for _, n := range s.SortedNames() {
		x := s.Nodes[n]
		p := "-"
		if x.IKEPort != 0 {
			p = fmt.Sprint(x.IKEPort)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Name, x.OverlayIP, dash(s.Owners[n]), dash(strings.Join(x.Endpoints, ",")), p, strings.Join(x.Tags, ","), dash(joinPrefixes(x.Routes)))
	}
	tw.Flush()
	fmt.Printf("netmap version %d, %d users, %d access rules, %d revoked certificates (CRL %d)\n", s.Version, len(s.Users), len(s.ACLs), len(s.Revoked), s.CRLNumber)
	return nil
}

func joinPrefixes(ps []netip.Prefix) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.String())
	}
	return strings.Join(out, ", ")
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cmdNetmap(c *cli) error {
	node := c.fs.String("node", "", "device")
	c.parse(args())
	m, err := c.open().NetMapFor(*node)
	if err != nil {
		return err
	}
	printJSON(m)
	return nil
}

func cmdUser(c *cli) error {
	c.json = c.fs.Bool("json", false, "JSON output (--list, --show)")
	list := c.fs.Bool("list", false, "list users")
	show := c.fs.Bool("show", false, "show one user")
	remove := c.fs.Bool("remove", false, "remove the user (their devices stay, unowned)")
	name := c.fs.String("name", "", "user name")
	email := c.fs.String("email", "", "email")
	var groups, add, rm multi
	c.fs.Var(&groups, "group", "set the user's groups, group:<name> (repeatable; replaces)")
	c.fs.Var(&add, "add-group", "add the user to a group (repeatable)")
	c.fs.Var(&rm, "remove-group", "remove the user from a group (repeatable)")
	c.parse(args())
	s := c.open()
	switch {
	case *list || *name == "":
		users := s.Export().Users
		if *c.json {
			printJSON(users)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USER\tEMAIL\tGROUPS\tDEVICES")
		for _, u := range users {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Name, dash(u.Email), dash(strings.Join(u.Groups, ",")), dash(strings.Join(devicesOf(s, u.Name), ",")))
		}
		return tw.Flush()
	case *remove:
		if err := s.RemoveUser(*name); err != nil {
			return err
		}
		s.Audit("cli", "remove-user", map[string]string{"user": *name})
		fmt.Printf("removed user %s (their devices stay, unowned)\n", *name)
	case (len(add) > 0 || len(rm) > 0) && s.Users[*name] != nil && *email == "" && !flagSet(c.fs, "group"):
		if err := s.ChangeUserGroups(*name, add, rm); err != nil {
			return err
		}
		s.Audit("cli", "change-user-groups", map[string]any{"user": *name, "add": add, "remove": rm})
		fmt.Printf("%s: groups %s\n", *name, strings.Join(s.Users[*name].Groups, ","))
	case *show || (*email == "" && len(groups) == 0 && s.Users[*name] != nil):
		u := s.Users[*name]
		if u == nil {
			return fmt.Errorf("no user %q", *name)
		}
		if *c.json {
			printJSON(map[string]any{"user": u, "devices": devicesOf(s, u.Name)})
			return nil
		}
		fmt.Printf("user:    %s\nemail:   %s\ngroups:  %s\ndevices: %s\n", u.Name, dash(u.Email), dash(strings.Join(u.Groups, ", ")), dash(strings.Join(devicesOf(s, u.Name), ", ")))
	default:
		// create or update in one atomic change: --group replaces the
		// groups, --add-group/--remove-group adjust them, neither keeps them
		if u := s.Users[*name]; u != nil {
			if *email == "" {
				*email = u.Email
			}
			if !flagSet(c.fs, "group") {
				groups = append(multi{}, u.Groups...)
			}
		}
		groups = adjust(groups, add, rm)
		if err := s.SaveUser(*name, *email, groups); err != nil {
			return err
		}
		s.Audit("cli", "save-user", map[string]any{"user": *name, "email": *email, "groups": groups})
		fmt.Printf("saved user %s %v\n", *name, []string(groups))
	}
	return nil
}

// adjust adds and removes entries, keeping order and dropping duplicates.
func adjust(list, add, rm []string) []string {
	drop := map[string]bool{}
	for _, r := range rm {
		drop[r] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, x := range append(append([]string{}, list...), add...) {
		if !drop[x] && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func devicesOf(s *control.State, user string) []string {
	out := []string{}
	for _, d := range s.SortedNames() {
		if s.Owners[d] == user {
			out = append(out, d)
		}
	}
	return out
}

func cmdGroup(c *cli) error {
	c.json = c.fs.Bool("json", false, "JSON output (--list, --show)")
	list := c.fs.Bool("list", false, "list groups")
	show := c.fs.Bool("show", false, "show a group's members")
	remove := c.fs.Bool("remove", false, "remove the group (refused while a rule uses it)")
	name := c.fs.String("name", "", "group:<name> (users) or tag:<name> (devices)")
	description := c.fs.String("description", "", "description")
	var add, rm multi
	c.fs.Var(&add, "add-user", "add a user to the group (repeatable)")
	c.fs.Var(&rm, "remove-user", "remove a user from the group (repeatable)")
	c.parse(args())
	s := c.open()
	switch {
	case *list || *name == "":
		gs := sortedGroups(s)
		if *c.json {
			printJSON(gs)
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "GROUP\tMEMBERS\tDESCRIPTION")
		for _, g := range gs {
			fmt.Fprintf(tw, "%s\t%d\t%s\n", g.Name, len(members(s, g.Name)), g.Description)
		}
		return tw.Flush()
	case *remove:
		if err := s.RemoveGroup(*name); err != nil {
			return err
		}
		s.Audit("cli", "remove-group", map[string]string{"group": *name})
		fmt.Printf("removed %s\n", *name)
	case len(add) > 0 || len(rm) > 0:
		if err := s.ChangeMembers(*name, add, rm); err != nil {
			return err
		}
		s.Audit("cli", "change-members", map[string]any{"group": *name, "add": add, "remove": rm})
		fmt.Printf("%s: %s\n", *name, dash(strings.Join(members(s, *name), ", ")))
	case *show:
		ms := members(s, *name)
		if *c.json {
			printJSON(map[string]any{"group": *name, "members": ms})
			return nil
		}
		fmt.Printf("%s: %s\n", *name, dash(strings.Join(ms, ", ")))
	default:
		if err := s.AddGroup(*name, *description); err != nil {
			return err
		}
		s.Audit("cli", "save-group", map[string]string{"group": *name, "description": *description})
		fmt.Printf("saved %s\n", *name)
	}
	return nil
}

// members lists a user group's users, or a device group's devices.
func members(s *control.State, g string) []string {
	var out []string
	if strings.HasPrefix(g, "tag:") {
		for _, d := range s.SortedNames() {
			for _, t := range s.Nodes[d].Tags {
				if t == g {
					out = append(out, d)
				}
			}
		}
		return out
	}
	for _, u := range s.Export().Users {
		for _, x := range u.Groups {
			if x == g {
				out = append(out, u.Name)
			}
		}
	}
	return out
}

func cmdDevice(c *cli) error {
	name := c.fs.String("name", "", "device")
	owner := c.fs.String("owner", "", "owning user, or - for nobody")
	c.json = c.fs.Bool("json", false, "JSON output (show)")
	var tags, add, rm multi
	c.fs.Var(&tags, "tag", "set the device groups, tag:<name> (repeatable; replaces)")
	c.fs.Var(&add, "add-tag", "add a device group (repeatable)")
	c.fs.Var(&rm, "remove-tag", "remove a device group (repeatable)")
	var routes, addRoute, rmRoute, endpoints multi
	c.fs.Var(&endpoints, "endpoint", "set where peers dial the device, IP or IP:port (repeatable; replaces; - for none)")
	c.fs.Var(&routes, "route", "set the networks this device routes to, e.g. 10.1.0.0/24 (repeatable; replaces; - for none)")
	c.fs.Var(&addRoute, "add-route", "add a routed network (repeatable)")
	c.fs.Var(&rmRoute, "remove-route", "remove a routed network (repeatable)")
	c.parse(args())
	s := c.open()
	n := s.Nodes[*name]
	if n == nil {
		return fmt.Errorf("no device %q", *name)
	}
	if len(endpoints) > 0 {
		var eps []string
		for _, e := range endpoints {
			if e != "-" {
				eps = append(eps, e)
			}
		}
		changed, err := s.SetEndpoints(*name, eps)
		if err != nil {
			return err
		}
		if changed {
			s.Audit("cli", "set-endpoints", map[string]any{"device": *name, "endpoints": eps})
			if *name == s.Control {
				fmt.Println("devices learn the new address from their next netmap; join tokens and sign-in links made earlier still name the old one")
			}
		}
		fmt.Printf("%s endpoints: %s\n", *name, dash(strings.Join(eps, ",")))
		if len(routes)+len(addRoute)+len(rmRoute) == 0 && *owner == "" && len(tags)+len(add)+len(rm) == 0 {
			return nil
		}
		n = s.Nodes[*name]
	}
	if len(routes)+len(addRoute)+len(rmRoute) > 0 {
		rs := append([]netip.Prefix{}, n.Routes...)
		if len(routes) > 0 {
			rs = nil
			for _, r := range routes {
				if r == "-" {
					continue
				}
				p, err := netip.ParsePrefix(r)
				if err != nil {
					return fmt.Errorf("--route %q: %v", r, err)
				}
				rs = append(rs, p)
			}
		}
		for _, r := range addRoute {
			p, err := netip.ParsePrefix(r)
			if err != nil {
				return fmt.Errorf("--add-route %q: %v", r, err)
			}
			rs = append(rs, p)
		}
		for _, r := range rmRoute {
			p, err := netip.ParsePrefix(r)
			if err != nil {
				return fmt.Errorf("--remove-route %q: %v", r, err)
			}
			var keep []netip.Prefix
			for _, x := range rs {
				if x != p {
					keep = append(keep, x)
				}
			}
			rs = keep
		}
		if err := s.SetRoutes(*name, rs); err != nil {
			return err
		}
		s.Audit("cli", "set-routes", map[string]any{"device": *name, "routes": s.Nodes[*name].Routes})
		fmt.Printf("%s routes: %s\n", *name, dash(joinPrefixes(s.Nodes[*name].Routes)))
		if len(s.Nodes[*name].Routes) > 0 {
			fmt.Println("grant access with a rule whose --dst names the network, e.g. pqmesh-control acl --src group:staff --dst " + s.Nodes[*name].Routes[0].String())
		}
		if *owner == "" && len(tags) == 0 && len(add) == 0 && len(rm) == 0 {
			return nil
		}
		n = s.Nodes[*name]
	}
	if *owner == "" && len(tags) == 0 && len(add) == 0 && len(rm) == 0 {
		var reach []string
		for _, b := range s.SortedNames() {
			if b != *name && s.Allowed(n, s.Nodes[b]) {
				reach = append(reach, b)
			}
		}
		var nets []string
		for _, b := range s.SortedNames() {
			for _, r := range s.RoutesFor(n, s.Nodes[b]) {
				nets = append(nets, r.String()+" via "+b)
			}
		}
		if *c.json {
			printJSON(map[string]any{"name": n.Name, "overlay": n.OverlayIP, "owner": s.Owners[n.Name], "tags": n.Tags, "endpoints": n.Endpoints,
				"routes": n.Routes, "reaches": reach, "reaches_networks": nets})
			return nil
		}
		fmt.Printf("device:   %s\noverlay:  %s\nowner:    %s\ngroups:   %s\nendpoint: %s\nroutes:   %s\nreaches:  %s\nnetworks: %s\n", n.Name, n.OverlayIP,
			dash(s.Owners[n.Name]), dash(strings.Join(n.Tags, ", ")), dash(strings.Join(n.Endpoints, ", ")), dash(joinPrefixes(n.Routes)),
			dash(strings.Join(reach, " ")), dash(strings.Join(nets, ", ")))
		return nil
	}
	o, t := s.Owners[*name], append([]string{}, n.Tags...)
	if *owner != "" {
		o = strings.TrimPrefix(*owner, "-")
	}
	if len(tags) > 0 {
		t = tags
	}
	for _, x := range add {
		t = append(t, x)
	}
	for _, x := range rm {
		var keep []string
		for _, y := range t {
			if y != x {
				keep = append(keep, y)
			}
		}
		t = keep
	}
	if err := s.SetDevice(*name, o, t); err != nil {
		return err
	}
	s.Audit("cli", "set-device", map[string]any{"device": *name, "owner": o, "tags": t})
	fmt.Printf("%s: owner %s, device groups %s\n", *name, dash(o), dash(strings.Join(s.Nodes[*name].Tags, ",")))
	return nil
}

func cmdACL(c *cli) error {
	c.json = c.fs.Bool("json", false, "JSON output (--list)")
	list := c.fs.Bool("list", false, "list rules")
	clear := c.fs.Bool("clear", false, "remove all rules (every device isolated)")
	removeRule := c.fs.Int("remove-rule", 0, "remove rule N (1-based, as --list numbers them)")
	ruleName := c.fs.String("rule-name", "", "a name for the new rule")
	var src, dst, ports multi
	c.fs.Var(&src, "src", "selector on one side (repeatable)")
	c.fs.Var(&dst, "dst", "selector on the other side (repeatable)")
	c.fs.Var(&ports, "port", "only this service, which --src may open on --dst: tcp/22, udp/161, tcp/8000-8100, tcp, icmp (repeatable)")
	c.parse(args())
	s := c.open()
	switch {
	case *clear:
		if err := s.ClearACLs(); err != nil {
			return err
		}
		s.Audit("cli", "clear-rules", nil)
		fmt.Println("all rules removed: every device is isolated (it can reach only the control node)")
	case *removeRule > 0:
		if err := s.RemoveACL(*removeRule - 1); err != nil {
			return err
		}
		s.Audit("cli", "remove-rule", map[string]int{"rule": *removeRule})
		fmt.Printf("removed rule %d\n", *removeRule)
	case *list || (len(src) == 0 && len(dst) == 0):
		if *c.json {
			printJSON(s.ACLs)
			return nil
		}
		if len(s.ACLs) == 0 {
			fmt.Println("no rules: every device is isolated (it can reach only the control node)")
		}
		for i, r := range s.ACLs {
			fmt.Printf("%d. %s\n", i+1, ruleText(r))
		}
	default:
		r := control.ACL{Name: *ruleName, Src: src, Dst: dst, Ports: ports}
		if err := s.AddACL(r); err != nil {
			return err
		}
		s.Audit("cli", "add-rule", r)
		fmt.Printf("added rule %s\n", ruleText(s.ACLs[len(s.ACLs)-1]))
	}
	return nil
}

// ruleText prints a rule: "a,b <-> c" (everything, both ways) or
// "a -> c  tcp/22,icmp" (services).
func ruleText(r control.ACL) string {
	t := strings.Join(r.Src, ",") + " <-> " + strings.Join(r.Dst, ",")
	if len(r.Ports) > 0 {
		t = strings.Join(r.Src, ",") + " -> " + strings.Join(r.Dst, ",") + "  " + strings.Join(r.Ports, ",")
	}
	if r.Name != "" {
		t += "  (" + r.Name + ")"
	}
	return t
}

func cmdAccess(c *cli) error {
	node := c.fs.String("node", "", "only this device")
	c.json = c.fs.Bool("json", false, "JSON output")
	c.parse(args())
	s := c.open()
	out := map[string][]string{}
	names := s.SortedNames()
	for _, a := range names {
		if *node != "" && a != *node {
			continue
		}
		reach := []string{}
		for _, b := range names {
			if a == b {
				continue
			}
			if ok, p := s.Access(s.Nodes[a], s.Nodes[b]); ok && p == nil {
				reach = append(reach, b)
			} else if ok {
				svc := b + "["
				if len(p.To) > 0 {
					svc += "to:" + strings.Join(p.To, ",")
				}
				if len(p.From) > 0 {
					if len(p.To) > 0 {
						svc += " "
					}
					svc += "from:" + strings.Join(p.From, ",")
				}
				reach = append(reach, svc+"]")
			}
		}
		out[a] = reach
	}
	if *c.json {
		printJSON(out)
		return nil
	}
	for _, a := range names {
		if r, ok := out[a]; ok {
			fmt.Printf("%s -> %s\n", a, strings.Join(r, " "))
		}
	}
	return nil
}

func cmdImport(c *cli) error {
	file := c.fs.String("file", "", "JSON directory file, or - for stdin")
	replaceRules := c.fs.Bool("replace-rules", false, "replace all rules with the file's")
	pruneUsers := c.fs.Bool("prune-users", false, "remove users not in the file")
	pruneGroups := c.fs.Bool("prune-groups", false, "remove user groups not in the file and not used by a rule")
	dry := c.fs.Bool("dry-run", false, "validate against a copy of the state; change nothing")
	c.parse(args())
	if *file == "" {
		return usagef("import needs --file FILE (or - for stdin)")
	}
	var r io.Reader = os.Stdin
	if *file != "-" {
		f, err := os.Open(*file)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	var d control.Directory
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("%s: %w", *file, err)
	}
	opts := control.ImportOptions{ReplaceRules: *replaceRules, PruneUsers: *pruneUsers, PruneGroups: *pruneGroups}
	if *dry {
		tmp, err := os.MkdirTemp("", "pqmesh-import-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		b, err := os.ReadFile(filepath.Join(*c.state, "state.json"))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, "state.json"), b, 0o600); err != nil {
			return err
		}
		ts, err := control.Open(tmp, c.tool)
		if err != nil {
			return err
		}
		sum, err := ts.Import(d, opts)
		if err != nil {
			return err
		}
		fmt.Println("dry run OK:", sum)
		return nil
	}
	s := c.open()
	sum, err := s.Import(d, opts)
	if err != nil {
		return err
	}
	s.Audit("cli", "import", map[string]any{"file": *file, "summary": sum})
	fmt.Println("imported:", sum)
	return nil
}

func cmdExport(c *cli) error {
	file := c.fs.String("file", "", "write here instead of stdout")
	c.parse(args())
	d := c.open().Export()
	if *file == "" {
		printJSON(d)
		return nil
	}
	return writeJSON(*file, d)
}

func cmdAudit(c *cli) error {
	n := c.fs.Int("tail", 50, "show the last N entries (0 = all)")
	c.parse(args())
	b, err := os.ReadFile(filepath.Join(*c.state, "audit.log"))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Println("no audit entries yet")
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if *n > 0 && len(lines) > *n {
		lines = lines[len(lines)-*n:]
	}
	for _, l := range lines {
		var e struct {
			Time   time.Time       `json:"time"`
			Actor  string          `json:"actor"`
			Action string          `json:"action"`
			Detail json.RawMessage `json:"detail"`
		}
		if json.Unmarshal([]byte(l), &e) != nil {
			fmt.Println(l)
			continue
		}
		fmt.Printf("%s  %-24s %-20s %s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Actor, e.Action, e.Detail)
	}
	return nil
}

func cmdServe(c *cli) error {
	port := c.fs.Int("port", 0, "API port on the control overlay address (default: the one in the state, 8080 unless set by init --control-port or an earlier --port)")
	renewBefore := c.fs.Duration("renew-before", 30*24*time.Hour, "renew device certificates this long before they expire (0 = never)")
	adminListen := c.fs.String("admin-listen", envOr("PQMESH_ADMIN_LISTEN", "127.0.0.1:8081"), "admin web UI listener (env PQMESH_ADMIN_LISTEN; loopback unless the admin password is set; empty or off = none)")
	adminUser := c.fs.String("admin-user", envOr("PQMESH_ADMIN_USER", "admin"), "username of the local admin account (env PQMESH_ADMIN_USER)")
	adminPassFile := c.fs.String("admin-password-file", os.Getenv("PQMESH_ADMIN_PASSWORD_FILE"), "file holding the local admin password (env PQMESH_ADMIN_PASSWORD_FILE, or the password itself in PQMESH_ADMIN_PASSWORD)")
	joinListen := c.fs.String("join-listen", envOr("PQMESH_JOIN_LISTEN", fmt.Sprintf(":%d", join.DefaultPort)), "join listener on the underlay, for devices enrolling with a join token (env PQMESH_JOIN_LISTEN; off = none)")
	webUI := c.fs.Bool("web-ui", envBool("PQMESH_WEB_UI", true), "serve the admin web UI and its API (env PQMESH_WEB_UI=off disables)")
	c.parse(args())
	s := c.open()
	cn, ok := s.Nodes[s.Control]
	if !ok {
		return fmt.Errorf("control node %q missing from state", s.Control)
	}
	if *port != 0 && *port != s.APIPort() {
		// record it, so every device's netmap names the new port
		log.Printf("control API port: %d -> %d", s.APIPort(), *port)
		if err := s.SetControlPort(*port); err != nil {
			return err
		}
		if m, err := s.NetMapFor(s.Control); err == nil {
			_ = writeJSON(filepath.Join(*c.state, "self", "netmap.json"), m)
		}
		s.Audit("cli", "control-port", map[string]any{"port": *port})
	}
	srv := &control.Server{Dir: *c.state, Tool: c.tool, NoAdmin: !*webUI}
	la, err := localAdmin(*adminUser, *adminPassFile, c.tool)
	if err != nil {
		return err
	}
	srv.LocalAdmin = la
	if *adminListen == "off" {
		*adminListen = ""
	}
	go maintenanceLoop(*c.state, c.tool, *renewBefore)
	if *joinListen != "" && *joinListen != "off" {
		go func() { log.Printf("join listener: %v", srv.ListenJoin(*joinListen)) }()
	}
	if *webUI && *adminListen != "" {
		go func() { log.Printf("admin listener: %v", srv.ListenAdmin(*adminListen)) }()
	} else if !*webUI {
		log.Printf("admin web UI disabled (PQMESH_WEB_UI=off); use the pqmesh-control CLI")
	}
	return srv.ListenAndServe(netip.AddrPortFrom(cn.OverlayIP, uint16(s.APIPort())).String())
}

// localAdmin builds the local admin account from --admin-password-file or
// PQMESH_ADMIN_PASSWORD; nil when neither is set. The variable is cleared so
// child processes (the openssl CLI) never inherit it.
func localAdmin(user, file string, tool ossl.Tool) (*control.LocalAdmin, error) {
	pass := os.Getenv("PQMESH_ADMIN_PASSWORD")
	_ = os.Unsetenv("PQMESH_ADMIN_PASSWORD")
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("admin password file: %w", err)
		}
		pass = string(b)
	}
	if pass == "" {
		return nil, nil
	}
	return control.NewLocalAdmin(user, pass, tool)
}

// maintenanceLoop renews device certificates before they expire and keeps
// the CRL fresh, twice a day.
func maintenanceLoop(dir string, tool ossl.Tool, before time.Duration) {
	for {
		s, err := control.Open(dir, tool)
		if err != nil {
			log.Printf("maintenance: %v", err)
			time.Sleep(time.Hour)
			continue
		}
		if before > 0 {
			if done, err := s.RenewDue(before); err != nil {
				log.Printf("renew: %v", err)
			} else if len(done) > 0 {
				s.Audit("serve", "renew", map[string]any{"devices": done})
				log.Printf("renewed certificates expiring within %s: %s", before, strings.Join(done, " "))
			}
		}
		if s.CRLDue() {
			if err := s.RefreshCRL(); err != nil {
				log.Printf("CRL: %v", err)
			} else {
				log.Printf("issued CRL number %d", s.CRLNumber)
			}
		}
		time.Sleep(12 * time.Hour)
	}
}

// envBool reads an on/off environment variable (off, false, 0, no = false).
func envBool(name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "":
		return def
	case "0", "off", "false", "no", "disabled":
		return false
	default:
		return true
	}
}

func sortedGroups(s *control.State) []control.Group {
	seen := map[string]bool{control.AdminGroup: true}
	out := []control.Group{{Name: control.AdminGroup, Description: "may use the admin web UI"}}
	for _, g := range s.Groups {
		if !seen[g.Name] {
			out = append(out, *g)
			seen[g.Name] = true
		}
	}
	for _, n := range s.Nodes {
		for _, t := range n.Tags {
			if !seen[t] {
				out = append(out, control.Group{Name: t})
				seen[t] = true
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func cmdDNS(c *cli) error {
	domain := c.fs.String("domain", "", "internal DNS domain, e.g. corp.example.com")
	remove := c.fs.Bool("remove", false, "stop sending the domain to its servers")
	list := c.fs.Bool("list", false, "list the split-DNS domains")
	c.json = c.fs.Bool("json", false, "JSON output (--list)")
	var servers multi
	c.fs.Var(&servers, "server", "DNS server address (repeatable)")
	c.parse(args())
	s := c.open()
	if *list || (*domain == "" && len(servers) == 0) {
		if *c.json {
			printJSON(s.DNS)
			return nil
		}
		if len(s.DNS) == 0 {
			fmt.Println("no split-DNS domains")
		}
		for _, d := range s.DNS {
			var a []string
			for _, x := range d.Servers {
				a = append(a, x.String())
			}
			fmt.Printf("%s -> %s\n", d.Domain, strings.Join(a, ", "))
		}
		return nil
	}
	if *domain == "" {
		return usagef("dns: --domain is required")
	}
	var addrs []netip.Addr
	for _, x := range servers {
		a, err := netip.ParseAddr(x)
		if err != nil {
			return fmt.Errorf("--server %q: %v", x, err)
		}
		addrs = append(addrs, a)
	}
	switch {
	case *remove && len(addrs) > 0:
		return usagef("dns: --remove takes no --server")
	case !*remove && len(addrs) == 0:
		return usagef("dns: give --server (or --remove)")
	}
	if err := s.SetDNS(*domain, addrs); err != nil {
		return err
	}
	s.Audit("cli", "dns", map[string]any{"domain": *domain, "servers": servers, "remove": *remove})
	if *remove {
		fmt.Printf("%s: removed\n", *domain)
	} else {
		fmt.Printf("%s -> %s (devices that may reach the servers get it with their next netmap)\n", *domain, strings.Join(servers, ", "))
	}
	return nil
}

func envOr(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

func cmdAuthKey(c *cli) error {
	create := c.fs.Bool("create", false, "create a join key and print its token")
	_ = c.fs.Bool("list", false, "list join keys (the default)")
	revoke := c.fs.String("revoke", "", "revoke a join key by ID")
	owner := c.fs.String("owner", "", "user the enrolled devices belong to")
	reusable := c.fs.Bool("reusable", false, "enrol any number of devices until it expires")
	expires := c.fs.Duration("expires", 24*time.Hour, "how long the token is valid")
	desc := c.fs.String("description", "", "note shown in --list")
	endpoint := c.fs.String("endpoint", "", "the join listener as devices reach it, HOST:PORT (default: the control node's first endpoint, port 7444)")
	c.json = c.fs.Bool("json", false, "JSON output (--list)")
	var tags multi
	c.fs.Var(&tags, "tag", "device group for the enrolled devices, tag:<name> (repeatable)")
	c.parse(args())
	s := c.open()
	switch {
	case *create:
		tok, k, err := s.CreateAuthKey(control.AuthKeyOptions{Description: *desc, Tags: tags, Owner: *owner,
			Reusable: *reusable, TTL: *expires, Endpoint: *endpoint})
		if err != nil {
			return err
		}
		s.Audit("cli", "authkey-create", map[string]any{"id": k.ID, "tags": k.Tags, "owner": k.Owner, "reusable": k.Reusable, "expires": k.Expires})
		use := "once"
		if k.Reusable {
			use = "any number of times"
		}
		fmt.Fprintf(os.Stderr, "join key %s: enrols %s until %s; devices join %s\n", k.ID, use, k.Expires.Format(time.RFC3339), tok.Endpoint)
		fmt.Fprintln(os.Stderr, "on the device: pqmeshd join <token> --name <device-name>   (keep the token secret; it is not stored)")
		fmt.Println(tok.String())
		return nil
	case *revoke != "":
		if err := s.RevokeAuthKey(*revoke); err != nil {
			return err
		}
		s.Audit("cli", "authkey-revoke", map[string]any{"id": *revoke})
		fmt.Printf("join key %s revoked\n", *revoke)
		return nil
	default: // --list
		if *c.json {
			type row struct {
				ID          string    `json:"id"`
				Description string    `json:"description,omitempty"`
				Tags        []string  `json:"tags,omitempty"`
				Owner       string    `json:"owner,omitempty"`
				Reusable    bool      `json:"reusable"`
				Uses        int       `json:"uses"`
				Created     time.Time `json:"created"`
				Expires     time.Time `json:"expires"`
				State       string    `json:"state"`
			}
			var out []row
			for _, k := range s.AuthKeys {
				st := "usable"
				if err := k.Usable(time.Now()); err != nil {
					st = err.Error()
				}
				out = append(out, row{k.ID, k.Description, k.Tags, k.Owner, k.Reusable, k.Uses, k.Created, k.Expires, st})
			}
			printJSON(out)
			return nil
		}
		if len(s.AuthKeys) == 0 {
			fmt.Println("no join keys (create one with --create)")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATE\tUSES\tEXPIRES\tTAGS\tOWNER\tDESCRIPTION")
		for _, k := range s.AuthKeys {
			st := "usable"
			if err := k.Usable(time.Now()); err != nil {
				st = err.Error()
			}
			if k.Reusable && st == "usable" {
				st = "usable (reusable)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n", k.ID, st, k.Uses, k.Expires.Format("2006-01-02 15:04"), dash(strings.Join(k.Tags, ",")), dash(k.Owner), dash(k.Description))
		}
		tw.Flush()
	}
	return nil
}

func cmdLoginLink(c *cli) error {
	endpoint := c.fs.String("endpoint", "", "the join listener as devices reach it, HOST:PORT (default: the control node's first endpoint, port 7444)")
	c.parse(args())
	s := c.open()
	l, err := s.LoginLink(*endpoint)
	if err != nil {
		return err
	}
	cfg, _ := sso.Load(*c.state)
	if !cfg.DeviceLogin {
		fmt.Fprintln(os.Stderr, "note: browser sign-in for devices is off; turn it on with 'pqmesh-control sso device-login --on'")
	}
	fmt.Println(l.String())
	return nil
}
