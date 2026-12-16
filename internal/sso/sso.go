// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package sso signs administrators in to the pqmesh admin web UI with an
// organisation's identity provider, over OpenID Connect or SAML 2.0 (for
// example Shibboleth), and maps the IdP's groups to pqmesh user groups.
//
// Every cryptographic check (ID token and SAML signatures, digests, random
// session identifiers) runs in the OpenSSL FIPS provider via internal/ossl;
// Go code only parses and compares.
package sso

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// Config is stored as sso.json in the control state directory.
type Config struct {
	// Mode is "oidc", "saml" or "" (SSO off).
	Mode string `json:"mode"`
	// PublicURL is the admin UI's base URL as browsers reach it, e.g.
	// http://100.96.0.1:8080 (the control node's overlay address), or the
	// https URL of a TLS reverse proxy in front of it.
	PublicURL string `json:"public_url"`
	OIDC      *OIDC  `json:"oidc,omitempty"`
	SAML      *SAML  `json:"saml,omitempty"`
	// GroupMap maps IdP group values (OIDC "groups" claim, SAML isMemberOf
	// or memberOf values) to pqmesh user groups, e.g.
	// "cn=netops,ou=groups,dc=example,dc=org" -> "group:netops".
	GroupMap map[string]string `json:"group_map,omitempty"`
	// GroupPrefix maps every IdP group that starts with it to a pqmesh group
	// of the rest of its name: with "pqmesh-", "pqmesh-netops" -> group:netops.
	GroupPrefix string `json:"group_prefix,omitempty"`
	// SyncGroups makes the IdP authoritative for the groups it manages: at
	// each login, the user is removed from managed groups the IdP no longer
	// asserts. Groups set by hand (CLI) that SSO never maps are kept.
	SyncGroups bool `json:"sync_groups"`
	// SessionHours is how long a sign-in lasts (default 8).
	SessionHours int `json:"session_hours,omitempty"`
	// DeviceLogin lets people enrol devices by signing in with the browser
	// (OpenID Connect): the browser returns to DeviceRedirectURI on the device
	// itself, which must be registered with the IdP for the same client.
	DeviceLogin       bool   `json:"device_login,omitempty"`
	DeviceRedirectURI string `json:"device_redirect_uri,omitempty"`
}

// OIDC configures an OpenID Connect provider (authorization code flow with
// PKCE and a client secret).
type OIDC struct {
	Issuer        string   `json:"issuer"`
	ClientID      string   `json:"client_id"`
	ClientSecret  string   `json:"client_secret,omitempty"`
	Scopes        []string `json:"scopes,omitempty"`         // default openid email profile
	UsernameClaim string   `json:"username_claim,omitempty"` // default preferred_username, then email
	GroupsClaim   string   `json:"groups_claim,omitempty"`   // default groups
	// JWKS pins the IdP's signing keys (JSON Web Key Set). If empty they are
	// fetched from the IdP's jwks_uri.
	JWKS json.RawMessage `json:"jwks,omitempty"`
}

// SAML configures a SAML 2.0 identity provider (Web Browser SSO profile:
// HTTP-Redirect AuthnRequest, HTTP-POST Response).
type SAML struct {
	// IdPMetadata is the IdP's metadata XML (EntityDescriptor).
	IdPMetadata string `json:"idp_metadata"`
	// IdPEntityID picks the IdP when the metadata holds several.
	IdPEntityID string `json:"idp_entity_id,omitempty"`
	// EntityID is this service provider's entity ID (default: the metadata URL).
	EntityID string `json:"entity_id,omitempty"`
	// UsernameAttrs are tried in order (Name or FriendlyName); default
	// eduPersonPrincipalName, mail, uid, then the NameID if persistent.
	UsernameAttrs []string `json:"username_attrs,omitempty"`
	// GroupAttrs carry group memberships; default isMemberOf, memberOf.
	GroupAttrs []string `json:"group_attrs,omitempty"`
	EmailAttrs []string `json:"email_attrs,omitempty"` // default mail
}

// Attribute names as Shibboleth and most SAML IdPs release them.
const (
	OIDeduPersonPrincipalName = "urn:oid:1.3.6.1.4.1.5923.1.1.1.6"
	OIDmail                   = "urn:oid:0.9.2342.19200300.100.1.3"
	OIDuid                    = "urn:oid:0.9.2342.19200300.100.1.1"
	OIDisMemberOf             = "urn:oid:1.3.6.1.4.1.5923.1.5.1.1"
	OIDdisplayName            = "urn:oid:2.16.840.1.113730.3.1.241"
)

// File is where Config lives in the control state directory.
const File = "sso.json"

// Load reads dir/sso.json; a missing file means SSO is off.
func Load(dir string) (Config, error) {
	var c Config
	b, err := os.ReadFile(filepath.Join(dir, File))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

// Save writes dir/sso.json (mode 0600: it may hold a client secret).
func Save(dir string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, File+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, File))
}

// Enabled reports whether SSO is configured.
func (c Config) Enabled() bool { return c.Mode == "oidc" || c.Mode == "saml" }

// Paths of the SSO endpoints, under the admin UI.
const (
	PathLogin    = "/admin/sso/login"
	PathLogout   = "/admin/sso/logout"
	PathCallback = "/admin/sso/oidc/callback"
	PathACS      = "/admin/sso/saml/acs"
	PathMetadata = "/admin/sso/saml/metadata"
)

func (c Config) url(path string) string { return strings.TrimRight(c.PublicURL, "/") + path }

// SPEntityID is the SAML service provider entity ID.
func (c Config) SPEntityID() string {
	if c.SAML != nil && c.SAML.EntityID != "" {
		return c.SAML.EntityID
	}
	return c.url(PathMetadata)
}

var pqGroupRE = regexp.MustCompile(`^group:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Validate checks a configuration before it is saved or used.
func (c Config) Validate() error {
	for k, v := range c.GroupMap {
		if k == "" || !pqGroupRE.MatchString(v) {
			return fmt.Errorf("group map %q -> %q: target must be group:<name>", k, v)
		}
	}
	if c.SessionHours < 0 || c.SessionHours > 24*30 {
		return fmt.Errorf("session_hours %d out of range 1..720", c.SessionHours)
	}
	if !c.Enabled() {
		return nil
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("public_url %q must be an http(s) URL", c.PublicURL)
	}
	switch c.Mode {
	case "oidc":
		if c.OIDC == nil || c.OIDC.Issuer == "" || c.OIDC.ClientID == "" {
			return errors.New("oidc needs an issuer and a client ID")
		}
		if iu, err := url.Parse(c.OIDC.Issuer); err != nil || iu.Scheme == "" || iu.Host == "" {
			return fmt.Errorf("oidc issuer %q is not a URL", c.OIDC.Issuer)
		}
	case "saml":
		if c.SAML == nil || strings.TrimSpace(c.SAML.IdPMetadata) == "" {
			return errors.New("saml needs the IdP's metadata")
		}
	}
	return nil
}

// MapGroups turns IdP group values into pqmesh groups.
func (c Config) MapGroups(idp []string) (groups []string) {
	set := map[string]bool{}
	for _, g := range idp {
		if v, ok := c.GroupMap[g]; ok {
			set[v] = true
			continue
		}
		if c.GroupPrefix != "" && strings.HasPrefix(g, c.GroupPrefix) {
			if n := "group:" + sanitize(strings.TrimPrefix(g, c.GroupPrefix)); pqGroupRE.MatchString(n) {
				set[n] = true
			}
		}
	}
	for g := range set {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	return groups
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// Identity is what the IdP asserted about the person who signed in.
type Identity struct {
	User   string   // lower-cased; becomes the pqmesh user name
	Email  string   //
	Groups []string // IdP group values, unmapped
	Via    string   // "oidc" or "saml"
}

// Session is a signed-in browser.
type Session struct {
	User    string
	Expires time.Time
}

type pending struct {
	returnTo string
	nonce    string // OIDC
	verifier string // OIDC PKCE
	expires  time.Time
}

// Provider runs sign-ins for one Config.
type Provider struct {
	Config
	tool ossl.Tool
	now  func() time.Time

	mu       sync.Mutex
	pending  map[string]pending
	sessions map[string]Session
	replay   map[string]time.Time

	saml *samlIdP
	oidc *oidcState
}

// New prepares a Provider; for SAML it parses the IdP metadata and keys.
func New(c Config, tool ossl.Tool) (*Provider, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	p := &Provider{Config: c, tool: tool, now: time.Now, pending: map[string]pending{},
		sessions: map[string]Session{}, replay: map[string]time.Time{}}
	switch c.Mode {
	case "saml":
		idp, err := parseIdPMetadata(tool, []byte(c.SAML.IdPMetadata), c.SAML.IdPEntityID)
		if err != nil {
			return nil, err
		}
		p.saml = idp
	case "oidc":
		p.oidc = &oidcState{}
	}
	return p, nil
}

func (p *Provider) random(n int) (string, error) {
	b, err := p.tool.Random(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// gc drops expired pending logins, sessions and replay entries.
func (p *Provider) gc() {
	now := p.now()
	for k, v := range p.pending {
		if now.After(v.expires) {
			delete(p.pending, k)
		}
	}
	for k, v := range p.sessions {
		if now.After(v.Expires) {
			delete(p.sessions, k)
		}
	}
	for k, v := range p.replay {
		if now.After(v) {
			delete(p.replay, k)
		}
	}
}

func (p *Provider) addPending(key string, v pending) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	if len(p.pending) > 10000 {
		return // refuse to grow without bound; the login simply fails
	}
	v.expires = p.now().Add(10 * time.Minute)
	p.pending[key] = v
}

// takePending returns and removes a pending login (one use only).
func (p *Provider) takePending(key string) (pending, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gc()
	v, ok := p.pending[key]
	delete(p.pending, key)
	return v, ok
}

// safeReturn keeps redirects inside the admin UI.
func safeReturn(s string) string {
	if strings.HasPrefix(s, "/admin/") && !strings.HasPrefix(s, "//") && !strings.ContainsAny(s, "\\\r\n") {
		return s
	}
	return "/admin/"
}

// LoginURL starts a sign-in and returns the IdP URL to send the browser to.
func (p *Provider) LoginURL(returnTo string) (string, error) {
	switch p.Mode {
	case "oidc":
		return p.oidcLoginURL(safeReturn(returnTo))
	case "saml":
		return p.samlLoginURL(safeReturn(returnTo))
	}
	return "", errors.New("SSO is not configured")
}

// Callback finishes a sign-in (OIDC redirect or SAML POST) and returns who
// signed in and where to send them.
func (p *Provider) Callback(r *http.Request) (Identity, string, error) {
	switch {
	case p.Mode == "oidc" && r.URL.Path == PathCallback:
		return p.oidcCallback(r)
	case p.Mode == "saml" && r.URL.Path == PathACS:
		return p.samlACS(r)
	}
	return Identity{}, "", errors.New("unexpected SSO callback")
}

// CookieName is the admin session cookie.
const CookieName = "pqmesh_session"

// NewSession signs the user in and returns the cookie to set.
func (p *Provider) NewSession(user string) (*http.Cookie, error) {
	id, err := p.random(32)
	if err != nil {
		return nil, err
	}
	hours := p.SessionHours
	if hours <= 0 {
		hours = 8
	}
	exp := p.now().Add(time.Duration(hours) * time.Hour)
	p.mu.Lock()
	p.gc()
	p.sessions[id] = Session{User: user, Expires: exp}
	p.mu.Unlock()
	return &http.Cookie{Name: CookieName, Value: id, Path: "/admin", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(p.PublicURL, "https://"), Expires: exp}, nil
}

// Session returns the request's signed-in session, if any.
func (p *Provider) Session(r *http.Request) (Session, bool) {
	c, err := r.Cookie(CookieName)
	if err != nil || len(c.Value) != 64 {
		return Session{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[c.Value]
	if !ok || p.now().After(s.Expires) {
		return Session{}, false
	}
	return s, true
}

// Logout ends the request's session and returns a cookie that clears it.
func (p *Provider) Logout(r *http.Request) *http.Cookie {
	if c, err := r.Cookie(CookieName); err == nil {
		p.mu.Lock()
		delete(p.sessions, c.Value)
		p.mu.Unlock()
	}
	return &http.Cookie{Name: CookieName, Value: "", Path: "/admin", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

var userRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._@+-]{0,126}[a-z0-9])?$`)

func normaliseUser(s string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(s))
	if !userRE.MatchString(u) {
		return "", fmt.Errorf("the IdP's user name %q is not usable as a pqmesh user name", s)
	}
	return u, nil
}

// DefaultDeviceRedirectURI is where the browser returns on the device.
const DefaultDeviceRedirectURI = "http://localhost:41113/callback"

// DeviceRedirect returns the device redirect URI in use.
func (c Config) DeviceRedirect() string {
	if c.DeviceRedirectURI != "" {
		return c.DeviceRedirectURI
	}
	return DefaultDeviceRedirectURI
}
