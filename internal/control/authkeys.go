// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// AuthKey is a join key: devices that present a token made from it enrol
// themselves (internal/join). Only the key's public half is stored.
type AuthKey struct {
	ID          string    `json:"id"`
	PubPEM      string    `json:"pub_pem"`
	Description string    `json:"description,omitempty"`
	Tags        []string  `json:"tags,omitempty"`
	Owner       string    `json:"owner,omitempty"`
	Reusable    bool      `json:"reusable,omitempty"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
	Uses        int       `json:"uses,omitempty"`
	Revoked     bool      `json:"revoked,omitempty"`
}

// Usable reports whether the key may enrol a device now.
func (k *AuthKey) Usable(now time.Time) error {
	switch {
	case k.Revoked:
		return errors.New("revoked")
	case !now.Before(k.Expires):
		return errors.New("expired")
	case !k.Reusable && k.Uses > 0:
		return errors.New("already used")
	}
	return nil
}

func (s *State) authKey(id string) *AuthKey {
	for i := range s.AuthKeys {
		if s.AuthKeys[i].ID == id {
			return &s.AuthKeys[i]
		}
	}
	return nil
}

// AuthKeyOptions describe a new join key.
type AuthKeyOptions struct {
	Description string
	Tags        []string // device groups the enrolled devices get
	Owner       string   // user the enrolled devices belong to
	Reusable    bool     // enrol any number of devices until it expires
	TTL         time.Duration
	Endpoint    string // host:port of the join listener, as devices reach it
}

// CreateAuthKey makes a join key and returns the token for devices. The
// token holds the key's private half; it is shown once and not stored.
func (s *State) CreateAuthKey(o AuthKeyOptions) (join.Token, AuthKey, error) {
	for _, t := range o.Tags {
		if !tagRE.MatchString(t) {
			return join.Token{}, AuthKey{}, fmt.Errorf("invalid tag %q: want tag:<name>", t)
		}
	}
	if o.Owner != "" && s.Users[o.Owner] == nil {
		return join.Token{}, AuthKey{}, fmt.Errorf("no user %q", o.Owner)
	}
	if o.TTL <= 0 || o.TTL > 366*24*time.Hour {
		return join.Token{}, AuthKey{}, errors.New("--expires must be between 1s and 366 days")
	}
	if len(o.Description) > 200 {
		return join.Token{}, AuthKey{}, errors.New("description too long")
	}
	ep := o.Endpoint
	if ep == "" {
		c := s.Nodes[s.Control]
		if c == nil || len(c.Endpoints) == 0 {
			return join.Token{}, AuthKey{}, errors.New("the control node has no public endpoint: give --endpoint HOST:PORT (the join listener as devices reach it)")
		}
		host := c.Endpoints[0]
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		ep = net.JoinHostPort(host, strconv.Itoa(join.DefaultPort))
	}
	if _, _, err := net.SplitHostPort(ep); err != nil {
		return join.Token{}, AuthKey{}, fmt.Errorf("--endpoint %q: want HOST:PORT", ep)
	}
	ca, err := os.ReadFile(s.path("ca.pem"))
	if err != nil {
		return join.Token{}, AuthKey{}, err
	}
	caHash, _ := hex.DecodeString(netmap.PEMHash(string(ca)))
	dir, err := os.MkdirTemp("", "pqmesh-authkey-*")
	if err != nil {
		return join.Token{}, AuthKey{}, err
	}
	defer os.RemoveAll(dir)
	kf := filepath.Join(dir, "k.pem")
	if err := s.ssl.GenMLDSA87(kf); err != nil {
		return join.Token{}, AuthKey{}, err
	}
	pem, err := os.ReadFile(kf)
	if err != nil {
		return join.Token{}, AuthKey{}, err
	}
	seed, err := join.SeedFromPEM(pem)
	if err != nil {
		return join.Token{}, AuthKey{}, err
	}
	pub, err := s.ssl.PublicKey(kf)
	if err != nil {
		return join.Token{}, AuthKey{}, err
	}
	id, err := s.ssl.Random(8)
	if err != nil {
		return join.Token{}, AuthKey{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	k := AuthKey{ID: hex.EncodeToString(id), PubPEM: string(pub), Description: o.Description, Tags: o.Tags,
		Owner: o.Owner, Reusable: o.Reusable, Created: now, Expires: now.Add(o.TTL)}
	if err := s.mutate(func() error {
		s.AuthKeys = append(s.AuthKeys, k)
		return nil
	}); err != nil {
		return join.Token{}, AuthKey{}, err
	}
	return join.Token{ID: id, Seed: seed, CAHash: caHash, Endpoint: ep}, k, nil
}

// RevokeAuthKey stops a join key from enrolling anything more.
func (s *State) RevokeAuthKey(id string) error {
	return s.mutate(func() error {
		k := s.authKey(id)
		if k == nil {
			return fmt.Errorf("no join key %q", id)
		}
		k.Revoked = true
		return nil
	})
}

// JoinKey returns the public key of a join key that may be used now.
func (s *State) JoinKey(id string) ([]byte, error) {
	k := s.authKey(id)
	if k == nil {
		return nil, errors.New("unknown join key")
	}
	if err := k.Usable(time.Now()); err != nil {
		return nil, fmt.Errorf("join key %s", err)
	}
	return []byte(k.PubPEM), nil
}

// Enrol uses join key id once and enrols the device name from its CSR, with
// the key's device groups and owner. It returns the device's first netmap:
// itself and the control node (the rest arrives through the tunnel).
func (s *State) Enrol(id, name, csrPEM string) (*netmap.NetMap, error) {
	var key AuthKey
	if err := s.mutate(func() error {
		k := s.authKey(id)
		if k == nil {
			return errors.New("unknown join key")
		}
		if err := k.Usable(time.Now()); err != nil {
			return fmt.Errorf("join key %s", err)
		}
		if _, taken := s.Nodes[name]; taken {
			return fmt.Errorf("a device named %q is already enrolled", name)
		}
		k.Uses++ // reserve it before signing, so a single-use key enrols once
		key = *k
		return nil
	}); err != nil {
		return nil, err
	}
	undo := func() {
		_ = s.mutate(func() error {
			if k := s.authKey(id); k != nil && k.Uses > 0 {
				k.Uses--
			}
			return nil
		})
	}
	dir, err := os.MkdirTemp("", "pqmesh-enrol-*")
	if err != nil {
		undo()
		return nil, err
	}
	defer os.RemoveAll(dir)
	csr := filepath.Join(dir, "node.csr")
	if err := os.WriteFile(csr, []byte(csrPEM), 0o600); err != nil {
		undo()
		return nil, err
	}
	n, err := s.Sign(csr, name, nil, key.Tags, 0)
	if err != nil {
		undo()
		return nil, err
	}
	if key.Owner != "" && s.Users[key.Owner] != nil {
		if err := s.SetDevice(name, key.Owner, n.Tags); err != nil {
			log.Printf("join: %s: owner %s: %v", name, key.Owner, err)
		}
	}
	s.Audit("join", "enrol", map[string]any{"device": name, "key": id, "overlay": n.OverlayIP.String()})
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
	m.Peers = keep
	m.DNS = nil
	return m, nil
}

// joinEnroller opens the state for every request, like the API does.
type joinEnroller struct{ s *Server }

func (j joinEnroller) JoinKey(id string) ([]byte, error) {
	st, err := Open(j.s.Dir, j.s.Tool)
	if err != nil {
		return nil, err
	}
	return st.JoinKey(id)
}

func (j joinEnroller) Enrol(id, name, csr string) (*netmap.NetMap, error) {
	st, err := Open(j.s.Dir, j.s.Tool)
	if err != nil {
		return nil, err
	}
	return st.Enrol(id, name, csr)
}

// ListenJoin serves the join endpoint on addr (the underlay: devices are not
// in the mesh yet). It answers one request type, signed with a join key.
func (s *Server) ListenJoin(addr string) error {
	mux := http.NewServeMux()
	mux.Handle(join.Path, join.Handler(s.Tool, joinEnroller{s}, log.Printf))
	lim := join.NewLimiter()
	limited := func(h http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			if !lim.Allow(ip) {
				writeReply(w, http.StatusTooManyRequests, join.SignedReply{Error: "too many sign-in attempts from this address; wait a minute"})
				return
			}
			h(w, r)
		})
	}
	mux.Handle(join.LoginBeginPath, limited(s.loginBegin))
	mux.Handle(join.LoginFinishPath, limited(s.loginFinish))
	srv := &http.Server{Addr: addr, Handler: mux,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		MaxHeaderBytes: 8 << 10}
	log.Printf("pqmesh-control: join listener on %s (devices enrol with a join token)", addr)
	return srv.ListenAndServe()
}
