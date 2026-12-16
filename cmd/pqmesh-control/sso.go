// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/sso"
)

const ssoHelp = `Subcommands:
  show                      print the configuration (the client secret is hidden)
  oidc  --issuer URL --client-id ID [--client-secret-file F] [--public-url URL]
        [--scope S]... [--username-claim C] [--groups-claim C] [--jwks-file F]
  saml  --idp-metadata FILE [--idp-entity-id ID] [--entity-id ID] [--public-url URL]
        [--username-attr A]... [--group-attr A]... [--email-attr A]...
  map   --idp-group VALUE --group group:NAME   map an IdP group to a pqmesh group
  unmap --idp-group VALUE
  set   [--group-prefix P] [--sync-groups=true|false] [--session-hours N]
  device-login --on|--off [--redirect-uri URI]
                            let people enrol devices by signing in with the browser
                            (OpenID Connect; register http://localhost:41113/callback
                            as a redirect URI of the same client), then hand out
                            'pqmesh-control login-link'
  sp-metadata               print this service provider's SAML metadata (give it to the IdP)
  off                       turn SSO off (the CLI and the local web UI keep working)

With SSO on, the web UI inside the mesh asks every visitor to sign in at the IdP;
only users in group:admins (directly, or through a mapped IdP group) get in.
The loopback listener (--admin-listen) stays open to local users without SSO.

--public-url is the address browsers use for the admin UI; the default is
http://<control overlay IP>:<control port, 8080 by default>. The IdP redirects browsers there, so it must be
reachable from the administrators' devices (inside the mesh).

Shibboleth IdP: register the output of 'sp-metadata', release
eduPersonPrincipalName (or mail/uid) and isMemberOf, and turn off assertion
encryption for this SP (relying-party override: encryptAssertions="false").
See docs/SSO.md.

Examples:
  pqmesh-control sso saml --idp-metadata idp-metadata.xml
  pqmesh-control sso sp-metadata > pqmesh-sp.xml
  pqmesh-control sso map --idp-group "cn=netops,ou=groups,dc=example,dc=org" --group group:admins
  pqmesh-control sso oidc --issuer https://login.example.org/realms/corp \
      --client-id pqmesh --client-secret-file /etc/pqmesh/oidc-secret
  pqmesh-control sso set --group-prefix pqmesh- --sync-groups=true`

func cmdSSO(c *cli) error {
	fs := c.fs
	var (
		publicURL                      = fs.String("public-url", "", "admin UI URL as browsers reach it (default http://<control overlay IP>:8080)")
		issuer                         = fs.String("issuer", "", "oidc: issuer URL")
		clientID                       = fs.String("client-id", "", "oidc: client ID")
		secretFile                     = fs.String("client-secret-file", "", "oidc: file holding the client secret (- for stdin)")
		userClaim                      = fs.String("username-claim", "", "oidc: claim for the user name (default preferred_username, email)")
		groupsClaim                    = fs.String("groups-claim", "", "oidc: claim with groups (default groups)")
		jwksFile                       = fs.String("jwks-file", "", "oidc: pin the IdP's signing keys (JWKS JSON) instead of fetching them")
		metaFile                       = fs.String("idp-metadata", "", "saml: IdP metadata XML file")
		idpEntity                      = fs.String("idp-entity-id", "", "saml: IdP entity ID (when the metadata holds several)")
		entityID                       = fs.String("entity-id", "", "saml: this SP's entity ID (default the SP metadata URL)")
		idpGroup                       = fs.String("idp-group", "", "map/unmap: IdP group value")
		group                          = fs.String("group", "", "map: pqmesh group (group:NAME)")
		prefix                         = fs.String("group-prefix", "", "set: map IdP groups starting with this to group:<rest> (empty = off)")
		sync                           = fs.String("sync-groups", "", "set: true = the IdP is authoritative for the groups it maps")
		hours                          = fs.Int("session-hours", 0, "set: how long a sign-in lasts (default 8)")
		scopes, uAttrs, gAttrs, eAttrs multi
	)
	c.json = fs.Bool("json", false, "show: JSON output")
	_ = fs.Bool("on", false, "device-login: turn browser sign-in for devices on")
	_ = fs.Bool("off", false, "device-login: turn it off")
	redirect := fs.String("redirect-uri", "", "device-login: where the browser returns on the device (default "+sso.DefaultDeviceRedirectURI+")")
	fs.Var(&scopes, "scope", "oidc: scope to request (repeatable; default openid email profile)")
	fs.Var(&uAttrs, "username-attr", "saml: attribute for the user name, tried in order (repeatable)")
	fs.Var(&gAttrs, "group-attr", "saml: attribute with groups (repeatable; default isMemberOf, memberOf)")
	fs.Var(&eAttrs, "email-attr", "saml: attribute with the email address (repeatable; default mail)")
	a := args()
	if len(a) == 0 || strings.HasPrefix(a[0], "-") {
		if len(a) > 0 && (a[0] == "-h" || a[0] == "--help" || a[0] == "-help") {
			fs.Usage()
			return nil
		}
		return usagef("sso: name a subcommand (show, oidc, saml, map, unmap, set, sp-metadata, off); see pqmesh-control help sso")
	}
	sub, rest := a[0], a[1:]
	c.parse(rest)
	if fs.NArg() > 0 {
		return usagef("sso %s: unexpected argument %q", sub, fs.Arg(0))
	}
	st := c.open()
	cfg, err := sso.Load(*c.state)
	if err != nil {
		return err
	}
	defURL := func() string {
		if *publicURL != "" {
			return *publicURL
		}
		if cfg.PublicURL != "" {
			return cfg.PublicURL
		}
		if n, ok := st.Nodes[st.Control]; ok {
			return "http://" + netip.AddrPortFrom(n.OverlayIP, uint16(st.APIPort())).String()
		}
		return ""
	}
	save := func(action string, detail any) error {
		if cfg.Enabled() {
			if _, err := sso.New(cfg, c.tool); err != nil {
				return err
			}
		}
		if err := sso.Save(*c.state, cfg); err != nil {
			return err
		}
		st.Audit("cli", action, detail)
		return nil
	}
	switch sub {
	case "show":
		return ssoShow(c, cfg)
	case "oidc":
		if *issuer == "" || *clientID == "" {
			return usagef("sso oidc: --issuer and --client-id are required")
		}
		o := &sso.OIDC{Issuer: *issuer, ClientID: *clientID, Scopes: scopes, UsernameClaim: *userClaim, GroupsClaim: *groupsClaim}
		if *secretFile != "" {
			b, err := readArg(*secretFile)
			if err != nil {
				return err
			}
			o.ClientSecret = strings.TrimSpace(string(b))
		} else if cfg.OIDC != nil && cfg.OIDC.Issuer == o.Issuer && cfg.OIDC.ClientID == o.ClientID {
			o.ClientSecret = cfg.OIDC.ClientSecret // keep the secret on reconfiguration
		}
		if *jwksFile != "" {
			b, err := readArg(*jwksFile)
			if err != nil {
				return err
			}
			if !json.Valid(b) {
				return errors.New("--jwks-file is not JSON")
			}
			o.JWKS = json.RawMessage(b)
		}
		cfg.Mode, cfg.PublicURL, cfg.OIDC, cfg.SAML = "oidc", defURL(), o, nil
		if err := save("sso-oidc", map[string]string{"issuer": o.Issuer, "client_id": o.ClientID}); err != nil {
			return err
		}
		fmt.Printf("OIDC sign-in on. Register this redirect URI at the IdP:\n  %s%s\n", strings.TrimRight(cfg.PublicURL, "/"), sso.PathCallback)
	case "saml":
		if *metaFile == "" {
			return usagef("sso saml: --idp-metadata is required")
		}
		b, err := readArg(*metaFile)
		if err != nil {
			return err
		}
		cfg.Mode, cfg.PublicURL, cfg.OIDC = "saml", defURL(), nil
		cfg.SAML = &sso.SAML{IdPMetadata: string(b), IdPEntityID: *idpEntity, EntityID: *entityID,
			UsernameAttrs: uAttrs, GroupAttrs: gAttrs, EmailAttrs: eAttrs}
		p, err := sso.New(cfg, c.tool)
		if err != nil {
			return err
		}
		if err := save("sso-saml", map[string]string{"idp": p.IdPSummary()}); err != nil {
			return err
		}
		fmt.Printf("SAML sign-in on. %s\nRegister this SP at the IdP (pqmesh-control sso sp-metadata):\n  entity ID %s\n  ACS (HTTP-POST) %s%s\n",
			p.IdPSummary(), cfg.SPEntityID(), strings.TrimRight(cfg.PublicURL, "/"), sso.PathACS)
	case "map":
		if *idpGroup == "" || *group == "" {
			return usagef("sso map: --idp-group and --group are required")
		}
		if cfg.GroupMap == nil {
			cfg.GroupMap = map[string]string{}
		}
		cfg.GroupMap[*idpGroup] = *group
		if err := cfg.Validate(); err != nil {
			return err
		}
		if err := save("sso-map", map[string]string{"idp_group": *idpGroup, "group": *group}); err != nil {
			return err
		}
		fmt.Printf("IdP group %q -> %s\n", *idpGroup, *group)
	case "unmap":
		if _, ok := cfg.GroupMap[*idpGroup]; !ok {
			return fmt.Errorf("IdP group %q is not mapped", *idpGroup)
		}
		delete(cfg.GroupMap, *idpGroup)
		if err := save("sso-unmap", map[string]string{"idp_group": *idpGroup}); err != nil {
			return err
		}
		fmt.Printf("IdP group %q unmapped\n", *idpGroup)
	case "set":
		changed := map[string]any{}
		if flagSet(fs, "group-prefix") {
			cfg.GroupPrefix, changed["group_prefix"] = *prefix, *prefix
		}
		switch *sync {
		case "":
		case "true", "on", "1":
			cfg.SyncGroups, changed["sync_groups"] = true, true
		case "false", "off", "0":
			cfg.SyncGroups, changed["sync_groups"] = false, false
		default:
			return usagef("--sync-groups takes true or false")
		}
		if *hours < 0 || *hours > 24*30 {
			return usagef("--session-hours must be 1..720")
		} else if *hours > 0 {
			cfg.SessionHours, changed["session_hours"] = *hours, *hours
		}
		if *publicURL != "" {
			cfg.PublicURL, changed["public_url"] = *publicURL, *publicURL
		}
		if len(changed) == 0 {
			return usagef("sso set: nothing to change")
		}
		if err := save("sso-set", changed); err != nil {
			return err
		}
		return ssoShow(c, cfg)
	case "device-login":
		on, off := flagSet(fs, "on"), flagSet(fs, "off")
		if on == off {
			return usagef("sso device-login: give --on or --off")
		}
		if on && cfg.Mode != "oidc" {
			return errors.New("browser sign-in for devices needs OpenID Connect: configure it first (pqmesh-control sso oidc ...)")
		}
		cfg.DeviceLogin = on
		if *redirect != "" {
			cfg.DeviceRedirectURI = *redirect
		}
		if err := save("sso-device-login", map[string]any{"on": on, "redirect_uri": cfg.DeviceRedirect()}); err != nil {
			return err
		}
		if on {
			fmt.Printf("device sign-in on: register %s as a redirect URI of client %q at the IdP,\n", cfg.DeviceRedirect(), cfg.OIDC.ClientID)
			fmt.Println("then give people the link from 'pqmesh-control login-link'. Only people in a mapped group can enrol.")
		} else {
			fmt.Println("device sign-in off: devices enrol with join tokens only")
		}
		return nil
	case "sp-metadata":
		if cfg.Mode != "saml" {
			return errors.New("SAML is not configured (pqmesh-control sso saml --idp-metadata FILE)")
		}
		p, err := sso.New(cfg, c.tool)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(p.SPMetadata())
		return err
	case "off":
		cfg.Mode = ""
		if err := save("sso-off", nil); err != nil {
			return err
		}
		fmt.Println("SSO off. Inside the mesh, the web UI is again open to devices owned by members of group:admins.")
	default:
		return usagef("sso: unknown subcommand %q; see pqmesh-control help sso", sub)
	}
	return nil
}

func ssoShow(c *cli, cfg sso.Config) error {
	if *c.json {
		if cfg.OIDC != nil && cfg.OIDC.ClientSecret != "" {
			o := *cfg.OIDC
			o.ClientSecret = "(set)"
			cfg.OIDC = &o
		}
		if cfg.SAML != nil {
			s := *cfg.SAML
			s.IdPMetadata = fmt.Sprintf("(%d bytes)", len(s.IdPMetadata))
			cfg.SAML = &s
		}
		printJSON(cfg)
		return nil
	}
	if !cfg.Enabled() {
		fmt.Println("SSO: off")
		return nil
	}
	fmt.Printf("SSO: %s\npublic URL: %s\n", cfg.Mode, cfg.PublicURL)
	switch cfg.Mode {
	case "oidc":
		o := cfg.OIDC
		secret := "none (public client, PKCE only)"
		if o.ClientSecret != "" {
			secret = "set"
		}
		keys := "fetched from the IdP"
		if len(o.JWKS) > 0 {
			keys = "pinned"
		}
		fmt.Printf("issuer: %s\nclient ID: %s\nclient secret: %s\nsigning keys: %s\nredirect URI: %s%s\n",
			o.Issuer, o.ClientID, secret, keys, strings.TrimRight(cfg.PublicURL, "/"), sso.PathCallback)
	case "saml":
		p, err := sso.New(cfg, c.tool)
		if err != nil {
			return err
		}
		fmt.Printf("%s\nSP entity ID: %s\nACS: %s%s\n", p.IdPSummary(), cfg.SPEntityID(), strings.TrimRight(cfg.PublicURL, "/"), sso.PathACS)
	}
	hours := cfg.SessionHours
	if hours == 0 {
		hours = 8
	}
	fmt.Printf("sessions: %d h\nsync groups: %v\n", hours, cfg.SyncGroups)
	if cfg.GroupPrefix != "" {
		fmt.Printf("group prefix: %q -> group:<rest>\n", cfg.GroupPrefix)
	}
	keys := make([]string, 0, len(cfg.GroupMap))
	for k := range cfg.GroupMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("map: %q -> %s\n", k, cfg.GroupMap[k])
	}
	if len(keys) == 0 && cfg.GroupPrefix == "" {
		fmt.Println("no group mappings: nobody gets group:admins from the IdP (add users to it with pqmesh-control user)")
	}
	return nil
}

func readArg(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	}
	return os.ReadFile(path)
}

func flagSet(fs *flag.FlagSet, name string) (set bool) {
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}
