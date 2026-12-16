// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package sso

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

type oidcState struct {
	mu        sync.Mutex
	meta      *oidcMeta
	jwks      *jwkSet
	fetchedAt time.Time
}

type oidcMeta struct {
	Issuer        string `json:"issuer"`
	AuthEndpoint  string `json:"authorization_endpoint"`
	TokenEndpoint string `json:"token_endpoint"`
	JWKSURI       string `json:"jwks_uri"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

// httpClient talks to the IdP (discovery, keys, token exchange).
var httpClient = &http.Client{Timeout: 15 * time.Second}

func getJSON(u string, v any) error {
	resp, err := httpClient.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// discover loads (and caches for an hour) the provider metadata and keys.
func (p *Provider) discover(force bool) (*oidcMeta, *jwkSet, error) {
	s := p.oidc
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.meta != nil && !force && time.Since(s.fetchedAt) < time.Hour {
		return s.meta, s.jwks, nil
	}
	var m oidcMeta
	if err := getJSON(strings.TrimRight(p.OIDC.Issuer, "/")+"/.well-known/openid-configuration", &m); err != nil {
		return nil, nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	if m.Issuer != p.OIDC.Issuer {
		return nil, nil, fmt.Errorf("OIDC discovery: issuer %q does not match the configured %q", m.Issuer, p.OIDC.Issuer)
	}
	var ks jwkSet
	if len(p.OIDC.JWKS) > 0 {
		if err := json.Unmarshal(p.OIDC.JWKS, &ks); err != nil {
			return nil, nil, fmt.Errorf("pinned JWKS: %w", err)
		}
	} else if err := getJSON(m.JWKSURI, &ks); err != nil {
		return nil, nil, fmt.Errorf("OIDC keys: %w", err)
	}
	s.meta, s.jwks, s.fetchedAt = &m, &ks, time.Now()
	return s.meta, s.jwks, nil
}

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func (p *Provider) oidcLoginURL(returnTo string) (string, error) {
	m, _, err := p.discover(false)
	if err != nil {
		return "", err
	}
	state, err := p.random(24)
	if err != nil {
		return "", err
	}
	nonce, err := p.random(24)
	if err != nil {
		return "", err
	}
	verifier, err := p.random(32)
	if err != nil {
		return "", err
	}
	sum, err := p.tool.Digest("sha256", []byte(verifier))
	if err != nil {
		return "", err
	}
	p.addPending(state, pending{returnTo: returnTo, nonce: nonce, verifier: verifier})
	scopes := p.OIDC.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.OIDC.ClientID},
		"redirect_uri":          {p.url(PathCallback)},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum)},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(m.AuthEndpoint, "?") {
		sep = "&"
	}
	return m.AuthEndpoint + sep + q.Encode(), nil
}

func (p *Provider) oidcCallback(r *http.Request) (Identity, string, error) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		return Identity{}, "", fmt.Errorf("the IdP refused the login: %s %s", e, q.Get("error_description"))
	}
	pend, ok := p.takePending(q.Get("state"))
	if !ok {
		return Identity{}, "", errors.New("OIDC callback answers no login started here (or it was already used)")
	}
	idToken, err := p.exchange(q.Get("code"), p.url(PathCallback), pend.verifier)
	if err != nil {
		return Identity{}, "", err
	}
	claims, err := p.verifyIDToken(idToken, pend.nonce)
	if err != nil {
		return Identity{}, "", err
	}
	id, err := p.identityFromClaims(claims)
	return id, pend.returnTo, err
}

// verifyIDToken checks the ID token's signature (in the FIPS provider) and
// its claims, and returns the claims.
func (p *Provider) verifyIDToken(token, nonce string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("ID token is not a JWS")
	}
	hb, err := b64url(parts[0])
	if err != nil {
		return nil, errors.New("ID token header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, errors.New("ID token header")
	}
	alg, ec, err := jwsAlg(hdr.Alg)
	if err != nil {
		return nil, err
	}
	sig, err := b64url(parts[2])
	if err != nil {
		return nil, errors.New("ID token signature encoding")
	}
	if ec {
		if sig, err = rawECDSAToDER(sig); err != nil {
			return nil, err
		}
	}
	signed := []byte(parts[0] + "." + parts[1])
	verified := false
	for try := 0; try < 2 && !verified; try++ {
		_, ks, err := p.discover(try == 1) // refetch once: the IdP may have rotated keys
		if err != nil {
			return nil, err
		}
		for _, k := range ks.Keys {
			if hdr.Kid != "" && k.Kid != hdr.Kid {
				continue
			}
			if k.Use != "" && k.Use != "sig" {
				continue
			}
			pub, err := jwkToPEM(k, ec)
			if err != nil {
				continue
			}
			if p.tool.Verify(pub, alg, signed, sig) == nil {
				verified = true
				break
			}
		}
		if len(p.OIDC.JWKS) > 0 {
			break // pinned keys: nothing to refetch
		}
	}
	if !verified {
		return nil, errors.New("ID token signature does not verify with the IdP's keys")
	}
	pb, err := b64url(parts[1])
	if err != nil {
		return nil, errors.New("ID token payload encoding")
	}
	var c map[string]any
	dec := json.NewDecoder(bytes.NewReader(pb))
	dec.UseNumber()
	if err := dec.Decode(&c); err != nil {
		return nil, errors.New("ID token payload")
	}
	if c["iss"] != p.OIDC.Issuer {
		return nil, fmt.Errorf("ID token issuer %v is not %q", c["iss"], p.OIDC.Issuer)
	}
	var auds []string
	switch a := c["aud"].(type) {
	case string:
		auds = []string{a}
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok {
				auds = append(auds, s)
			}
		}
	}
	okAud := false
	for _, a := range auds {
		if a == p.OIDC.ClientID {
			okAud = true
		}
	}
	if !okAud {
		return nil, errors.New("ID token is not for this client (aud)")
	}
	if len(auds) > 1 && c["azp"] != p.OIDC.ClientID {
		return nil, errors.New("ID token azp is not this client")
	}
	now := p.now()
	num := func(k string) (time.Time, bool) {
		n, ok := c[k].(json.Number)
		if !ok {
			return time.Time{}, false
		}
		f, err := n.Float64()
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(int64(f), 0), true
	}
	exp, ok := num("exp")
	if !ok || !now.Add(-clockSkew).Before(exp) {
		return nil, errors.New("ID token has expired")
	}
	if nbf, ok := num("nbf"); ok && now.Add(clockSkew).Before(nbf) {
		return nil, errors.New("ID token is not valid yet")
	}
	if iat, ok := num("iat"); ok && now.Add(clockSkew).Before(iat) {
		return nil, errors.New("ID token was issued in the future (check the clocks)")
	}
	if c["nonce"] != nonce {
		return nil, errors.New("ID token nonce does not match the login")
	}
	return c, nil
}

func (p *Provider) identityFromClaims(c map[string]any) (Identity, error) {
	str := func(k string) string { s, _ := c[k].(string); return s }
	var user string
	if k := p.OIDC.UsernameClaim; k != "" {
		user = str(k)
	} else {
		for _, k := range []string{"preferred_username", "email", "sub"} {
			if user = str(k); user != "" {
				break
			}
		}
	}
	if user == "" {
		return Identity{}, errors.New("the ID token has no user name claim")
	}
	u, err := normaliseUser(user)
	if err != nil {
		return Identity{}, err
	}
	gk := p.OIDC.GroupsClaim
	if gk == "" {
		gk = "groups"
	}
	var groups []string
	switch g := c[gk].(type) {
	case []any:
		for _, x := range g {
			if s, ok := x.(string); ok {
				groups = append(groups, s)
			}
		}
	case string:
		groups = strings.Fields(g)
	}
	return Identity{User: u, Email: str("email"), Groups: groups, Via: "oidc"}, nil
}

func jwsAlg(a string) (ossl.SigAlg, bool, error) {
	switch a {
	case "RS256":
		return ossl.SigAlg{Digest: "sha256"}, false, nil
	case "RS384":
		return ossl.SigAlg{Digest: "sha384"}, false, nil
	case "RS512":
		return ossl.SigAlg{Digest: "sha512"}, false, nil
	case "PS256":
		return ossl.SigAlg{Digest: "sha256", PSS: true}, false, nil
	case "PS384":
		return ossl.SigAlg{Digest: "sha384", PSS: true}, false, nil
	case "PS512":
		return ossl.SigAlg{Digest: "sha512", PSS: true}, false, nil
	case "ES256":
		return ossl.SigAlg{Digest: "sha256"}, true, nil
	case "ES384":
		return ossl.SigAlg{Digest: "sha384"}, true, nil
	case "ES512":
		return ossl.SigAlg{Digest: "sha512"}, true, nil
	}
	return ossl.SigAlg{}, false, fmt.Errorf("ID token algorithm %q not accepted", a)
}

var (
	oidRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidEC    = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidCurve = map[string]asn1.ObjectIdentifier{
		"P-256": {1, 2, 840, 10045, 3, 1, 7},
		"P-384": {1, 3, 132, 0, 34},
		"P-521": {1, 3, 132, 0, 35},
	}
	curveBytes = map[string]int{"P-256": 32, "P-384": 48, "P-521": 66}
)

// jwkToPEM encodes a JWK's public key as a PEM SubjectPublicKeyInfo. This is
// encoding only; the FIPS provider checks the key when it verifies.
func jwkToPEM(k jwk, wantEC bool) ([]byte, error) {
	type algID struct {
		Alg   asn1.ObjectIdentifier
		Param asn1.RawValue `asn1:"optional"`
	}
	type spki struct {
		Alg algID
		Key asn1.BitString
	}
	var der []byte
	var err error
	switch {
	case k.Kty == "RSA" && !wantEC:
		n, err1 := b64url(k.N)
		e, err2 := b64url(k.E)
		if err1 != nil || err2 != nil || len(n) < 256 {
			return nil, errors.New("RSA JWK unusable (keys under 2048 bits are refused)")
		}
		pk, err := asn1.Marshal(struct{ N, E *big.Int }{new(big.Int).SetBytes(n), new(big.Int).SetBytes(e)})
		if err != nil {
			return nil, err
		}
		der, err = asn1.Marshal(spki{algID{oidRSA, asn1.NullRawValue}, asn1.BitString{Bytes: pk, BitLength: 8 * len(pk)}})
		if err != nil {
			return nil, err
		}
	case k.Kty == "EC" && wantEC:
		oc, ok := oidCurve[k.Crv]
		if !ok {
			return nil, fmt.Errorf("EC curve %q not accepted", k.Crv)
		}
		x, err1 := b64url(k.X)
		y, err2 := b64url(k.Y)
		size := curveBytes[k.Crv]
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("EC JWK unusable")
		}
		param, _ := asn1.Marshal(oc)
		pt := append(append([]byte{4}, x...), y...)
		der, err = asn1.Marshal(spki{algID{oidEC, asn1.RawValue{FullBytes: param}}, asn1.BitString{Bytes: pt, BitLength: 8 * len(pt)}})
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("key type does not match the algorithm")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// exchange redeems an authorization code at the token endpoint (PKCE, and the
// client secret if there is one) and returns the ID token.
func (p *Provider) exchange(code, redirectURI, verifier string) (string, error) {
	m, _, err := p.discover(false)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}, "client_id": {p.OIDC.ClientID}}
	req, err := http.NewRequest(http.MethodPost, m.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.OIDC.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(p.OIDC.ClientID), url.QueryEscape(p.OIDC.ClientSecret))
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("OIDC token exchange: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("OIDC token exchange: %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.IDToken == "" {
		return "", errors.New("OIDC token response has no id_token")
	}
	return tok.IDToken, nil
}

// DeviceAuthURL starts a device sign-in (OpenID Connect only): the browser
// returns to the device's own loopback address (redirectURI), and the device
// hands the code back through the join listener. The device chose state and
// the PKCE challenge; this server chose nonce and checks it in the ID token.
func (p *Provider) DeviceAuthURL(redirectURI, state, nonce, challenge string) (string, error) {
	if p.Mode != "oidc" || p.OIDC == nil {
		return "", errors.New("browser sign-in for devices needs OpenID Connect (pqmesh-control sso oidc)")
	}
	m, _, err := p.discover(false)
	if err != nil {
		return "", err
	}
	scopes := p.OIDC.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.OIDC.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {strings.Join(scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"prompt":                {"select_account"},
	}
	sep := "?"
	if strings.Contains(m.AuthEndpoint, "?") {
		sep = "&"
	}
	return m.AuthEndpoint + sep + q.Encode(), nil
}

// DeviceExchange redeems the code a device received and returns who signed
// in; the ID token must carry nonce.
func (p *Provider) DeviceExchange(code, redirectURI, verifier, nonce string) (Identity, error) {
	idToken, err := p.exchange(code, redirectURI, verifier)
	if err != nil {
		return Identity{}, err
	}
	claims, err := p.verifyIDToken(idToken, nonce)
	if err != nil {
		return Identity{}, err
	}
	return p.identityFromClaims(claims)
}
