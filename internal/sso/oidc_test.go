// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeOP is a minimal OpenID provider: discovery, JWKS, token endpoint.
type fakeOP struct {
	t   *testing.T
	srv *httptest.Server
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey

	mu        sync.Mutex
	codes     map[string]codeReq // code -> what the login asked for
	alg       string             // RS256, PS256, ES256, none, HS256
	kid       string
	claims    func(c map[string]any) // tweak the ID token claims
	tamper    bool
	secretOK  string
	lastBasic string
}

type codeReq struct{ nonce, challenge string }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFakeOP(t *testing.T) *fakeOP {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	op := &fakeOP{t: t, rsa: rk, ec: ek, codes: map[string]codeReq{}, alg: "RS256", kid: "rsa1", secretOK: "s3cret"}
	mux := http.NewServeMux()
	op.srv = httptest.NewServer(mux)
	t.Cleanup(op.srv.Close)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": op.srv.URL, "authorization_endpoint": op.srv.URL + "/auth",
			"token_endpoint": op.srv.URL + "/token", "jwks_uri": op.srv.URL + "/jwks"})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(op.jwks())
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		u, p, _ := r.BasicAuth()
		op.mu.Lock()
		op.lastBasic = u + ":" + p
		cr, ok := op.codes[r.PostForm.Get("code")]
		delete(op.codes, r.PostForm.Get("code"))
		op.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		switch {
		case !ok:
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		case p != op.secretOK || u != "pqmesh":
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		case b64(sum[:]) != cr.challenge:
			http.Error(w, `{"error":"invalid_grant","error_description":"PKCE"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "x", "token_type": "Bearer", "id_token": op.idToken(cr.nonce)})
	})
	return op
}

func (op *fakeOP) jwks() map[string]any {
	ex := op.ec.PublicKey
	return map[string]any{"keys": []map[string]string{
		{"kty": "RSA", "kid": "rsa1", "use": "sig", "n": b64(op.rsa.N.Bytes()), "e": b64(big.NewInt(int64(op.rsa.E)).Bytes())},
		{"kty": "EC", "kid": "ec1", "use": "sig", "crv": "P-256", "x": b64(ex.X.FillBytes(make([]byte, 32))), "y": b64(ex.Y.FillBytes(make([]byte, 32)))},
	}}
}

func (op *fakeOP) idToken(nonce string) string {
	now := time.Now().Unix()
	c := map[string]any{"iss": op.srv.URL, "aud": "pqmesh", "sub": "f81d4fae", "exp": now + 300, "iat": now, "nonce": nonce,
		"preferred_username": "Bob", "email": "bob@example.org", "groups": []string{"pqmesh-admins", "staff"}}
	if op.claims != nil {
		op.claims(c)
	}
	h, _ := json.Marshal(map[string]string{"alg": op.alg, "kid": op.kid, "typ": "JWT"})
	p, _ := json.Marshal(c)
	in := b64(h) + "." + b64(p)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch op.alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, op.rsa, crypto.SHA256, d[:])
	case "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, op.rsa, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, op.ec, d[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256": // the classic confusion: the RSA modulus as an HMAC key
		m := hmac.New(sha256.New, op.rsa.N.Bytes())
		m.Write([]byte(in))
		sig = m.Sum(nil)
	case "none":
	}
	if op.tamper {
		c["preferred_username"] = "admin"
		p, _ = json.Marshal(c)
		in = b64(h) + "." + b64(p)
	}
	return in + "." + b64(sig)
}

// login runs the browser's part: start, "authenticate" at the OP, and come
// back to the callback with the code.
func (op *fakeOP) login(t *testing.T, p *Provider) (Identity, string, error) {
	t.Helper()
	u, err := p.LoginURL("/admin/#devices")
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(u)
	q := pu.Query()
	if pu.Path != "/auth" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("redirect_uri") != publicURL+PathCallback || q.Get("client_id") != "pqmesh" || !strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("authorization URL %s", u)
	}
	code := "c" + q.Get("state")[:8]
	op.mu.Lock()
	op.codes[code] = codeReq{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	op.mu.Unlock()
	cb := httptest.NewRequest("GET", PathCallback+"?code="+code+"&state="+q.Get("state"), nil)
	return p.Callback(cb)
}

func oidcProvider(t *testing.T, op *fakeOP) *Provider {
	p, err := New(Config{Mode: "oidc", PublicURL: publicURL, GroupPrefix: "pqmesh-",
		OIDC: &OIDC{Issuer: op.srv.URL, ClientID: "pqmesh", ClientSecret: "s3cret"}}, tool(t))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOIDCLogin(t *testing.T) {
	op := newFakeOP(t)
	for _, c := range []struct{ alg, kid string }{{"RS256", "rsa1"}, {"PS256", "rsa1"}, {"ES256", "ec1"}, {"RS256", ""}} {
		t.Run(c.alg+"/"+c.kid, func(t *testing.T) {
			op.alg, op.kid = c.alg, c.kid
			p := oidcProvider(t, op)
			id, ret, err := op.login(t, p)
			if err != nil {
				t.Fatal(err)
			}
			if id.User != "bob" || id.Email != "bob@example.org" || ret != "/admin/#devices" || id.Via != "oidc" {
				t.Fatalf("%+v %q", id, ret)
			}
			if g := p.MapGroups(id.Groups); len(g) != 1 || g[0] != "group:admins" {
				t.Fatalf("groups %v", g)
			}
			if op.lastBasic != "pqmesh:s3cret" {
				t.Fatalf("client auth %q", op.lastBasic)
			}
		})
	}
}

func TestOIDCRejects(t *testing.T) {
	op := newFakeOP(t)
	cases := []struct {
		name string
		set  func()
		want string
	}{
		{"alg none", func() { op.alg = "none" }, "not accepted"},
		{"HS256 with the RSA key as secret", func() { op.alg = "HS256" }, "not accepted"},
		{"tampered payload", func() { op.tamper = true }, "does not verify"},
		{"unknown kid", func() { op.kid = "nope" }, "does not verify"},
		{"wrong audience", func() { op.claims = func(c map[string]any) { c["aud"] = "other" } }, "aud"},
		{"several audiences, no azp", func() { op.claims = func(c map[string]any) { c["aud"] = []string{"pqmesh", "other"} } }, "azp"},
		{"expired", func() { op.claims = func(c map[string]any) { c["exp"] = time.Now().Add(-10 * time.Minute).Unix() } }, "expired"},
		{"no exp", func() { op.claims = func(c map[string]any) { delete(c, "exp") } }, "expired"},
		{"not yet valid", func() { op.claims = func(c map[string]any) { c["nbf"] = time.Now().Add(10 * time.Minute).Unix() } }, "not valid yet"},
		{"wrong issuer", func() { op.claims = func(c map[string]any) { c["iss"] = "https://evil.example" } }, "issuer"},
		{"wrong nonce", func() { op.claims = func(c map[string]any) { c["nonce"] = "x" } }, "nonce"},
		{"wrong client secret", func() { op.secretOK = "other" }, "invalid_client"},
		{"bad user name", func() {
			op.claims = func(c map[string]any) { c["preferred_username"] = "bob smith<script>" }
		}, "user name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			op.alg, op.kid, op.claims, op.tamper, op.secretOK = "RS256", "rsa1", nil, false, "s3cret"
			c.set()
			_, _, err := op.login(t, oidcProvider(t, op))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
	// a callback replayed (same state twice) and one with a made-up state
	op.alg, op.kid, op.claims, op.tamper, op.secretOK = "RS256", "rsa1", nil, false, "s3cret"
	p := oidcProvider(t, op)
	u, _ := p.LoginURL("/admin/")
	pu, _ := url.Parse(u)
	st := pu.Query().Get("state")
	op.codes["c1"] = codeReq{nonce: pu.Query().Get("nonce"), challenge: pu.Query().Get("code_challenge")}
	if _, _, err := p.Callback(httptest.NewRequest("GET", PathCallback+"?code=c1&state="+st, nil)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Callback(httptest.NewRequest("GET", PathCallback+"?code=c1&state="+st, nil)); err == nil {
		t.Fatal("replayed callback accepted")
	}
	if _, _, err := p.Callback(httptest.NewRequest("GET", PathCallback+"?code=c1&state=forged", nil)); err == nil {
		t.Fatal("forged state accepted")
	}
	if _, _, err := p.Callback(httptest.NewRequest("GET", PathCallback+"?error=access_denied&state="+st, nil)); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("IdP error: %v", err)
	}
}

func TestOIDCPinnedKeysAndSmallRSA(t *testing.T) {
	op := newFakeOP(t)
	pin, _ := json.Marshal(op.jwks())
	p, err := New(Config{Mode: "oidc", PublicURL: publicURL, OIDC: &OIDC{Issuer: op.srv.URL, ClientID: "pqmesh", ClientSecret: "s3cret", JWKS: pin}}, tool(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := op.login(t, p); err != nil {
		t.Fatalf("pinned keys: %v", err)
	}
	// the IdP rotates to a key that is not pinned: refused
	op.rsa, _ = rsa.GenerateKey(rand.Reader, 2048)
	if _, _, err := op.login(t, p); err == nil {
		t.Fatal("token from an unpinned key accepted")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := jwkToPEM(jwk{Kty: "RSA", N: b64(small.N.Bytes()), E: "AQAB"}, false); err == nil {
		t.Fatal("1024-bit RSA key accepted")
	}
	if _, err := jwkToPEM(jwk{Kty: "EC", Crv: "secp256k1", X: "AA", Y: "AA"}, true); err == nil {
		t.Fatal("non-NIST curve accepted")
	}
}
