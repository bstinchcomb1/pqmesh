// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

// Browser sign-in for devices (internal/join/login.go describes the
// exchange): the join listener answers LoginBeginPath and LoginFinishPath.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/sso"
)

type loginSession struct {
	name, csr, redirect, nonce string
	pub                        []byte
	expires                    time.Time
}

type logins struct {
	mu sync.Mutex
	m  map[string]*loginSession
}

func (l *logins) put(id string, s *loginSession) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*loginSession{}
	}
	now := time.Now()
	for k, v := range l.m {
		if now.After(v.expires) {
			delete(l.m, k)
		}
	}
	if len(l.m) > 1000 {
		return // refuse to grow without bound; the begin will fail its finish
	}
	l.m[id] = s
}

func (l *logins) take(id string) *loginSession {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.m[id]
	delete(l.m, id)
	if s == nil || time.Now().After(s.expires) {
		return nil
	}
	return s
}

// LoginLink returns the link devices use to sign in: the join listener's
// address (default: the control node's first endpoint, TCP 7444), the CA's
// fingerprint and the control node's key fingerprint. It holds no secret.
func (s *State) LoginLink(endpoint string) (join.Link, error) {
	c := s.Nodes[s.Control]
	if c == nil {
		return join.Link{}, errors.New("no control node in the state")
	}
	if endpoint == "" {
		if len(c.Endpoints) == 0 {
			return join.Link{}, errors.New("the control node has no public endpoint: give --endpoint HOST:PORT (the join listener as devices reach it)")
		}
		host := c.Endpoints[0]
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		endpoint = net.JoinHostPort(host, strconv.Itoa(join.DefaultPort))
	}
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return join.Link{}, fmt.Errorf("--endpoint %q: want HOST:PORT", endpoint)
	}
	ca, err := os.ReadFile(s.path("ca.pem"))
	if err != nil {
		return join.Link{}, err
	}
	pub, _, err := s.ssl.CertPublicKey([]byte(c.CertPEM))
	if err != nil {
		return join.Link{}, err
	}
	caHash, _ := hex.DecodeString(netmap.PEMHash(string(ca)))
	keyHash, _ := hex.DecodeString(netmap.PEMHash(string(pub)))
	return join.Link{CAHash: caHash, KeyHash: keyHash, Endpoint: endpoint}, nil
}

// signReply signs a payload with the control node's key.
func (srv *Server) signReply(v any) join.SignedReply {
	st, err := Open(srv.Dir, srv.Tool)
	if err != nil {
		return join.SignedReply{Error: "control node: " + err.Error()}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return join.SignedReply{Error: err.Error()}
	}
	sig, err := srv.Tool.SignMLDSA(filepath.Join(srv.Dir, "self", "node.key"), b)
	if err != nil {
		return join.SignedReply{Error: "control node: cannot sign: " + err.Error()}
	}
	ca, err := os.ReadFile(filepath.Join(srv.Dir, "ca.pem"))
	if err != nil {
		return join.SignedReply{Error: err.Error()}
	}
	return join.SignedReply{Payload: b, Signature: sig, Cert: st.Nodes[st.Control].CertPEM, CA: string(ca)}
}

func writeReply(w http.ResponseWriter, code int, r join.SignedReply) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(r)
}

// readSigned decodes an Envelope; the caller verifies the signature.
func readSigned(r *http.Request, v any) (join.Envelope, error) {
	var env join.Envelope
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&env); err != nil {
		return env, errors.New("malformed request")
	}
	if err := json.Unmarshal(env.Request, v); err != nil {
		return env, errors.New("malformed request")
	}
	return env, nil
}

// deviceLogin is the SSO provider for device sign-in, or an error saying why
// there is none.
func (srv *Server) deviceLogin() (*sso.Provider, error) {
	p, err := srv.provider()
	if err != nil {
		return nil, err
	}
	if p == nil || !p.DeviceLogin {
		return nil, errors.New("browser sign-in is not turned on for this mesh: ask your administrator for a join token (or to run 'pqmesh-control sso device-login --on')")
	}
	return p, nil
}

func (srv *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	var req join.LoginBegin
	env, err := readSigned(r, &req)
	if err != nil {
		writeReply(w, http.StatusBadRequest, join.SignedReply{Error: err.Error()})
		return
	}
	p, err := srv.deviceLogin()
	if err != nil {
		writeReply(w, http.StatusForbidden, join.SignedReply{Error: err.Error()})
		return
	}
	fail := func(msg string) { writeReply(w, http.StatusBadRequest, join.SignedReply{Error: msg}) }
	if err := ValidateName(req.Name); err != nil {
		fail(err.Error())
		return
	}
	if d := time.Since(time.Unix(req.Time, 0)); d > join.MaxSkew || d < -join.MaxSkew {
		fail("this device's clock is off by more than 10 minutes")
		return
	}
	if req.RedirectURI != p.DeviceRedirect() {
		fail(fmt.Sprintf("this mesh expects the browser to return to %s", p.DeviceRedirect()))
		return
	}
	pub, err := srv.Tool.CSRPublicKey([]byte(req.CSR))
	if err != nil {
		fail(err.Error())
		return
	}
	if err := srv.Tool.VerifyMLDSA(pub, env.Request, env.Signature); err != nil {
		fail("the request is not signed with the key in its certificate request")
		return
	}
	if st, err := Open(srv.Dir, srv.Tool); err == nil && st.Nodes[req.Name] != nil {
		fail(fmt.Sprintf("a device named %q is already enrolled", req.Name))
		return
	}
	rnd, err := srv.Tool.Random(48)
	if err != nil {
		fail(err.Error())
		return
	}
	id, nonce := hex.EncodeToString(rnd[:24]), base64.RawURLEncoding.EncodeToString(rnd[24:])
	authURL, err := p.DeviceAuthURL(req.RedirectURI, req.State, nonce, req.Challenge)
	if err != nil {
		fail(err.Error())
		return
	}
	exp := time.Now().Add(10 * time.Minute)
	srv.logins.put(id, &loginSession{name: req.Name, csr: req.CSR, redirect: req.RedirectURI, nonce: nonce, pub: pub, expires: exp})
	writeReply(w, http.StatusOK, srv.signReply(join.LoginBeginReply{Session: id, AuthURL: authURL, Expires: exp.Unix()}))
}

func (srv *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	var req join.LoginFinish
	env, err := readSigned(r, &req)
	if err != nil {
		writeReply(w, http.StatusBadRequest, join.SignedReply{Error: err.Error()})
		return
	}
	fail := func(code int, msg string) { writeReply(w, code, join.SignedReply{Error: msg}) }
	sess := srv.logins.take(req.Session)
	if sess == nil {
		fail(http.StatusForbidden, "this sign-in expired or was already used: start again")
		return
	}
	if err := srv.Tool.VerifyMLDSA(sess.pub, env.Request, env.Signature); err != nil {
		fail(http.StatusForbidden, "the request is not signed by the device that started the sign-in")
		return
	}
	p, err := srv.deviceLogin()
	if err != nil {
		fail(http.StatusForbidden, err.Error())
		return
	}
	id, err := p.DeviceExchange(req.Code, sess.redirect, req.Verifier, sess.nonce)
	if err != nil {
		log.Printf("device sign-in for %s refused: %v", sess.name, err)
		fail(http.StatusForbidden, "the identity provider's answer was refused: "+err.Error())
		return
	}
	st, err := Open(srv.Dir, srv.Tool)
	if err != nil {
		fail(http.StatusInternalServerError, err.Error())
		return
	}
	if len(p.MapGroups(id.Groups)) == 0 && st.Users[id.User] == nil {
		log.Printf("device sign-in by %s refused: no pqmesh group and not a pqmesh user", id.User)
		fail(http.StatusForbidden, fmt.Sprintf("%s signed in, but is not allowed on this mesh (no mapped group): ask your administrator", id.User))
		return
	}
	if _, err := st.SSOLogin(id, p.Config); err != nil {
		fail(http.StatusForbidden, err.Error())
		return
	}
	m, err := st.EnrolFor(id.User, sess.name, sess.csr)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	log.Printf("device %s (%s) enrolled by browser sign-in as %s (%s)", sess.name, m.Self.OverlayIP, id.User, id.Via)
	writeReply(w, http.StatusOK, srv.signReply(m))
}

// EnrolFor enrols a device owned by user from its CSR (browser sign-in) and
// returns its first netmap (itself and the control node).
func (s *State) EnrolFor(user, name, csrPEM string) (*netmap.NetMap, error) {
	dir, err := os.MkdirTemp("", "pqmesh-enrol-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	csr := filepath.Join(dir, "node.csr")
	if err := os.WriteFile(csr, []byte(csrPEM), 0o600); err != nil {
		return nil, err
	}
	n, err := s.Sign(csr, name, nil, nil, 0)
	if err != nil {
		return nil, err
	}
	if err := s.SetDevice(name, user, n.Tags); err != nil {
		return nil, err
	}
	s.Audit("sso:"+user, "enrol", map[string]any{"device": name, "overlay": n.OverlayIP.String()})
	m, err := s.NetMapFor(name)
	if err != nil {
		return nil, err
	}
	var keep []netmap.Node
	for _, p := range m.Peers {
		if p.OverlayIP == m.ControlOverlayIP {
			keep = append(keep, p)
		}
	}
	m.Peers, m.DNS = keep, nil
	return m, nil
}
