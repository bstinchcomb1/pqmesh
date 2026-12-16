// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package join

// Browser sign-in: a device enrols as the person who signs in with the
// organisation's identity provider (OpenID Connect).
//
//  1. The device sends its name, CSR, PKCE challenge and state to the join
//     listener (LoginBeginPath), signed with its new key.
//  2. The control node answers with the IdP's sign-in URL, signed with the
//     control node's key; the device checks that signature against the CA and
//     control key fingerprints in its login link, so nobody can substitute a
//     URL of their own.
//  3. The person signs in; the browser returns to the device's own loopback
//     address with a code.
//  4. The device hands over the code and the PKCE verifier (LoginFinishPath),
//     signed with its key. The control node redeems the code, checks the ID
//     token (signature in the FIPS provider, nonce, audience, expiry), and
//     enrols the device owned by that person, with their groups' access.
//
// The login link carries no secret: it names the control node and pins its
// CA and key. Admins can put it in installers.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// Paths on the join listener.
const (
	LoginBeginPath  = "/v1/login/begin"
	LoginFinishPath = "/v1/login/finish"
)

const linkPrefix = "pqml1."

// Link is a login link: where the control node is and what it is.
type Link struct {
	CAHash   []byte // SHA-384 of the CA certificate (PEM)
	KeyHash  []byte // SHA-384 of the control node's public key (PEM)
	Endpoint string // host:port of the join listener
}

func (l Link) String() string {
	var b bytes.Buffer
	b.Write(l.CAHash)
	b.Write(l.KeyHash)
	b.WriteString(l.Endpoint)
	return linkPrefix + base64.RawURLEncoding.EncodeToString(b.Bytes())
}

// ParseLink decodes a login link.
func ParseLink(s string) (Link, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, linkPrefix) {
		return Link{}, errors.New("not a pqmesh sign-in link (they start with " + linkPrefix + ")")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, linkPrefix))
	if err != nil || len(b) < 48+48+3 {
		return Link{}, errors.New("malformed sign-in link (copied in full?)")
	}
	l := Link{CAHash: b[:48], KeyHash: b[48:96], Endpoint: string(b[96:])}
	return l, checkEndpoint(l.Endpoint)
}

// IsLink tells a login link from a join token.
func IsLink(s string) bool { return strings.HasPrefix(strings.TrimSpace(s), linkPrefix) }

// LoginBegin is the device's first request.
type LoginBegin struct {
	Name        string `json:"name"`
	CSR         string `json:"csr"`
	RedirectURI string `json:"redirect_uri"`
	State       string `json:"state"`
	Challenge   string `json:"code_challenge"` // PKCE, S256
	Time        int64  `json:"time"`
}

// LoginBeginReply is the control node's answer (inside a SignedReply).
type LoginBeginReply struct {
	Session string `json:"session"`
	AuthURL string `json:"auth_url"`
	Expires int64  `json:"expires"`
}

// LoginFinish hands over the code.
type LoginFinish struct {
	Session  string `json:"session"`
	Code     string `json:"code"`
	Verifier string `json:"code_verifier"`
	Time     int64  `json:"time"`
}

// SignedReply is a control node answer signed with its key: Payload is the
// JSON signed; the device checks Cert against the CA (both pinned by the link).
type SignedReply struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
	Cert      string `json:"cert"`
	CA        string `json:"ca"`
	Error     string `json:"error,omitempty"`
}

// Verify checks a control node reply against the login link and returns the
// payload.
func (l Link) Verify(tool ossl.Tool, r SignedReply) ([]byte, error) {
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	if netmap.PEMHash(r.CA) != hex.EncodeToString(l.CAHash) {
		return nil, errors.New("sign-in: the control node's CA is not the one in the link; refusing (someone may be intercepting the connection)")
	}
	if err := tool.VerifyCert([]byte(r.CA), []byte(r.Cert)); err != nil {
		return nil, fmt.Errorf("sign-in: the control node's certificate does not verify: %w", err)
	}
	pub, _, err := tool.CertPublicKey([]byte(r.Cert))
	if err != nil {
		return nil, err
	}
	if netmap.PEMHash(string(pub)) != hex.EncodeToString(l.KeyHash) {
		return nil, errors.New("sign-in: the answer is not from the control node named in the link; refusing")
	}
	if err := tool.VerifyMLDSA(pub, r.Payload, r.Signature); err != nil {
		return nil, errors.New("sign-in: the control node's signature does not verify; refusing")
	}
	return r.Payload, nil
}

// LoginPending is a browser sign-in waiting for the person.
type LoginPending struct {
	URL    string
	result chan loginResult
	cancel context.CancelFunc
}

type loginResult struct {
	m   *netmap.NetMap
	err error
}

// Wait blocks until the sign-in completes, fails or ctx ends.
func (p *LoginPending) Wait(ctx context.Context) (*netmap.NetMap, error) {
	select {
	case r := <-p.result:
		return r.m, r.err
	case <-ctx.Done():
		p.cancel()
		return nil, ctx.Err()
	}
}

// Cancel abandons the sign-in.
func (p *LoginPending) Cancel() { p.cancel() }

// LoginOptions tune StartLogin (tests).
type LoginOptions struct {
	// Listen is the loopback address the browser returns to (default
	// localhost:41113, both 127.0.0.1 and ::1).
	Listen  string
	Timeout time.Duration // default 10 minutes
}

// StartLogin begins a browser sign-in: it creates the node key in dir if
// there is none, asks the control node for the sign-in URL and listens for
// the browser's return. Open p.URL in the browser, then p.Wait.
func StartLogin(ctx context.Context, tool ossl.Tool, link Link, name, dir string, o LoginOptions) (*LoginPending, error) {
	if o.Listen == "" {
		o.Listen = "localhost:41113"
	}
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Minute
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, csr := filepath.Join(dir, "node.key"), filepath.Join(dir, "node.csr")
	if _, err := os.Stat(key); os.IsNotExist(err) {
		if err := tool.GenMLDSA87(key); err != nil {
			return nil, err
		}
	}
	if err := tool.CSR(key, "/CN="+name, csr); err != nil {
		return nil, err
	}
	csrPEM, err := os.ReadFile(csr)
	if err != nil {
		return nil, err
	}
	rnd, err := tool.Random(64)
	if err != nil {
		return nil, err
	}
	state := base64.RawURLEncoding.EncodeToString(rnd[:24])
	verifier := base64.RawURLEncoding.EncodeToString(rnd[24:])
	sum, err := tool.Digest("sha256", []byte(verifier))
	if err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(o.Listen)
	if err != nil {
		return nil, err
	}
	redirect := "http://localhost:" + port + "/callback"

	// listen before asking, so the address is ours when the browser returns
	var lns []net.Listener
	for _, a := range []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)} {
		if ln, err := net.Listen("tcp", a); err == nil {
			lns = append(lns, ln)
		}
	}
	if len(lns) == 0 {
		return nil, fmt.Errorf("cannot listen on localhost:%s for the browser's return (is another sign-in running?)", port)
	}
	closeAll := func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}
	var begin LoginBeginReply
	if err := postSigned(ctx, tool, link, key, LoginBeginPath, LoginBegin{Name: name, CSR: string(csrPEM), RedirectURI: redirect,
		State: state, Challenge: base64.RawURLEncoding.EncodeToString(sum), Time: time.Now().Unix()}, &begin); err != nil {
		closeAll()
		return nil, err
	}
	// signed by the control node, so authentic; still, open only web URLs
	if u, err := url.Parse(begin.AuthURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		closeAll()
		return nil, fmt.Errorf("sign-in: the identity provider's address %q is not a web address", begin.AuthURL)
	}

	lctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	p := &LoginPending{URL: begin.AuthURL, result: make(chan loginResult, 1), cancel: cancel}
	codes := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if q.Get("state") != state {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, page("This sign-in link is not the one pqmesh is waiting for. Start again from pqmesh."))
			return
		}
		if e := q.Get("error"); e != "" {
			fmt.Fprint(w, page("The sign-in was not completed: "+e+" "+q.Get("error_description")))
			select {
			case p.result <- loginResult{err: fmt.Errorf("the identity provider refused the sign-in: %s %s", e, q.Get("error_description"))}:
			default:
			}
			return
		}
		fmt.Fprint(w, page("Signed in. pqmesh is connecting this device; you can close this tab."))
		select {
		case codes <- q.Get("code"):
		default:
		}
	})}
	for _, ln := range lns {
		go func(ln net.Listener) { _ = srv.Serve(ln) }(ln)
	}
	go func() {
		defer cancel()
		defer srv.Close()
		var code string
		select {
		case code = <-codes:
		case <-lctx.Done():
			select {
			case p.result <- loginResult{err: errors.New("the sign-in was not completed in time (start again)")}:
			default:
			}
			return
		}
		var m netmap.NetMap
		err := postSigned(lctx, tool, link, key, LoginFinishPath, LoginFinish{Session: begin.Session, Code: code,
			Verifier: verifier, Time: time.Now().Unix()}, &m)
		if err == nil {
			err = checkIssued(tool, &m, link.CAHash, key, name, dir)
		}
		if err != nil {
			p.result <- loginResult{err: err}
			return
		}
		p.result <- loginResult{m: &m}
	}()
	return p, nil
}

func page(msg string) string {
	return `<!doctype html><meta charset="utf-8"><title>pqmesh</title>` +
		`<body style="font-family:system-ui,sans-serif;max-width:32em;margin:4em auto;line-height:1.5">` +
		`<h2>pqmesh</h2><p>` + html.EscapeString(msg) + `</p></body>`
}

// postSigned sends v signed with the device key and verifies the signed
// reply against the link; out receives the payload.
func postSigned(ctx context.Context, tool ossl.Tool, link Link, key, path string, v, out any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	sig, err := tool.SignMLDSA(key, b)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(Envelope{Request: b, Signature: sig})
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+link.Endpoint+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	hr.Header.Set("Content-Type", "application/json")
	cl := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := cl.Do(hr)
	if err != nil {
		return fmt.Errorf("cannot reach the control node at %s: %w", link.Endpoint, err)
	}
	defer resp.Body.Close()
	var r SignedReply
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return fmt.Errorf("unreadable answer from %s (HTTP %d)", link.Endpoint, resp.StatusCode)
	}
	payload, err := link.Verify(tool, r)
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, out)
}

// checkIssued checks a netmap issued to this device (CA as pinned, the
// certificate verifies and is for this device's key) and writes it.
func checkIssued(tool ossl.Tool, m *netmap.NetMap, caHash []byte, key, name, dir string) error {
	if err := m.Validate(); err != nil {
		return err
	}
	if netmap.PEMHash(m.CAPEM) != hex.EncodeToString(caHash) {
		return errors.New("enrolment: the CA in the answer is not the expected one; refusing it")
	}
	if err := tool.VerifyCert([]byte(m.CAPEM), []byte(m.Self.CertPEM)); err != nil {
		return fmt.Errorf("enrolment: the issued certificate does not verify against the CA: %w", err)
	}
	mine, err := tool.PublicKey(key)
	if err != nil {
		return err
	}
	theirs, _, err := tool.CertPublicKey([]byte(m.Self.CertPEM))
	if err != nil {
		return err
	}
	if !bytes.Equal(bytes.TrimSpace(mine), bytes.TrimSpace(theirs)) {
		return errors.New("enrolment: the issued certificate is not for this device's key; refusing it")
	}
	if m.Self.Name != name {
		return fmt.Errorf("enrolment: enrolled as %q, asked for %q", m.Self.Name, name)
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "netmap.json"), append(b, '\n'), 0o600)
}
