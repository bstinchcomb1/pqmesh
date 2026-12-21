// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
	"github.com/bstinchcomb1/pqmesh/internal/sso"
)

// Server is the control-plane HTTP API.
//
// Authentication model: the server binds ONLY to the control node's overlay
// address. Packets from an overlay address can only arrive through an IPsec
// SA whose traffic selectors pin that address to the peer's ML-DSA-87
// certificate identity (charon installs "in"/"fwd" policies that drop
// plaintext packets matching them). The source IP is therefore an
// authenticated identity, the same trust model Tailscale uses for its
// tailnet IPs. Run pqverify to confirm no plaintext bypass exists.
//
// Agents long-poll GET /v1/netmap?known=N&wait=S: the request is held until
// the netmap version differs from N (answered within about WatchEvery) or S
// seconds pass (304 Not Modified, no body). This keeps changes fast while an
// idle node costs one small request per wait period over a metered link.
type Server struct {
	Dir  string
	Tool ossl.Tool
	// MaxWait caps how long one long-poll is held (default 15 minutes).
	MaxWait time.Duration
	// WatchEvery is how often state.json is checked for changes (default 1s).
	WatchEvery time.Duration
	// NoAdmin turns the admin web UI and its API off (PQMESH_WEB_UI=off);
	// the pqmesh-control CLI still does everything.
	NoAdmin bool
	// LocalAdmin, if set, guards the admin listener with a username and
	// password (PQMESH_ADMIN_PASSWORD) and lets it listen beyond loopback.
	LocalAdmin *LocalAdmin

	logins logins // browser sign-ins of devices in progress

	ssoMu   sync.Mutex
	ssoProv *sso.Provider
	ssoMod  time.Time

	once    sync.Once
	mu      sync.Mutex
	ver     int
	changed chan struct{}
}

// provider returns the SSO provider for the current sso.json (nil when SSO
// is off), rebuilding it when the file changes.
func (s *Server) provider() (*sso.Provider, error) {
	fi, err := os.Stat(s.Dir + "/" + sso.File)
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	if err != nil {
		s.ssoProv, s.ssoMod = nil, time.Time{}
		return nil, nil
	}
	if s.ssoProv != nil && fi.ModTime().Equal(s.ssoMod) {
		return s.ssoProv, nil
	}
	cfg, err := sso.Load(s.Dir)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		s.ssoProv, s.ssoMod = nil, fi.ModTime()
		return nil, nil
	}
	p, err := sso.New(cfg, s.Tool)
	if err != nil {
		return nil, fmt.Errorf("SSO configuration: %w", err)
	}
	s.ssoProv, s.ssoMod = p, fi.ModTime()
	return p, nil
}

// DefaultMaxWait is the longest a long-poll is held.
const DefaultMaxWait = 15 * time.Minute

func (s *Server) maxWait() time.Duration {
	if s.MaxWait > 0 {
		return s.MaxWait
	}
	return DefaultMaxWait
}

// state re-reads state.json on every request so operator CLI changes
// (sign, acl) take effect without restarting the API. Fine at MVP scale;
// see docs/ROADMAP.md for the database-backed store.
func (s *Server) state() (*State, error) { return Open(s.Dir, s.Tool) }

// watch notices state.json changes (the CLI writes it from another process)
// and wakes every waiting long-poll. One stat per WatchEvery, whatever the
// number of waiting agents.
func (s *Server) startWatch() {
	s.once.Do(func() {
		s.changed = make(chan struct{})
		if st, err := s.state(); err == nil {
			s.ver = st.Version
		}
		every := s.WatchEvery
		if every <= 0 {
			every = time.Second
		}
		go func() {
			var mod time.Time
			var size int64
			for {
				if fi, err := os.Stat(s.Dir + "/state.json"); err == nil &&
					(!fi.ModTime().Equal(mod) || fi.Size() != size) {
					mod, size = fi.ModTime(), fi.Size()
					if st, err := s.state(); err == nil {
						s.mu.Lock()
						if st.Version != s.ver {
							s.ver = st.Version
							close(s.changed)
							s.changed = make(chan struct{})
						}
						s.mu.Unlock()
					}
				}
				time.Sleep(every)
			}
		}()
	})
}

// waitChange blocks until the netmap version differs from known, the wait
// expires, or the client goes away. It reports whether a change was seen.
func (s *Server) waitChange(r *http.Request, known int, wait time.Duration) bool {
	s.startWatch()
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		s.mu.Lock()
		v, ch := s.ver, s.changed
		s.mu.Unlock()
		if v != known {
			return true
		}
		select {
		case <-ch:
		case <-t.C:
			return false
		case <-r.Context().Done():
			return false
		}
	}
}

func (s *Server) caller(st *State, r *http.Request) (string, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "", false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	n, ok := st.NodeByOverlayIP(ip)
	if !ok {
		return "", false
	}
	return n.Name, true
}

func etag(v int) string { return `"v` + strconv.Itoa(v) + `"` }

func (s *Server) netmap(w http.ResponseWriter, r *http.Request) {
	st, err := s.state()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	who, ok := s.caller(st, r)
	if !ok {
		http.Error(w, "unknown caller", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	s.recordSeen(st, who, q)
	known, _ := strconv.Atoi(q.Get("known"))
	if inm := r.Header.Get("If-None-Match"); inm != "" && known == 0 {
		known, _ = strconv.Atoi(strings.Trim(strings.TrimPrefix(strings.Trim(inm, `"`), "v"), `"`))
	}
	if known > 0 && known == st.Version {
		wait := time.Duration(0)
		if secs, err := strconv.Atoi(q.Get("wait")); err == nil && secs > 0 {
			wait = min(time.Duration(secs)*time.Second, s.maxWait())
		}
		if wait == 0 || !s.waitChange(r, known, wait) {
			w.Header().Set("ETag", etag(known))
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if st, err = s.state(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	name, ok := s.caller(st, r) // re-check: the node may have been removed while waiting
	if !ok {
		http.Error(w, "unknown caller", http.StatusForbidden)
		return
	}
	m, err := st.NetMapFor(name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Compact form: leave out the ~10 KB PEMs the agent already holds.
	m.CASHA384 = netmap.PEMHash(m.CAPEM)
	if h := q.Get("ca"); h != "" && h == m.CASHA384 {
		m.CAPEM = ""
	}
	if h := q.Get("cert"); h != "" && h == netmap.PEMHash(m.Self.CertPEM) {
		m.Self.CertPEM = ""
	}
	compact := func(pem, hash *string, param string) {
		if *pem != "" {
			*hash = netmap.PEMHash(*pem)
			if h := q.Get(param); h != "" && h == *hash {
				*pem = ""
			}
		}
	}
	compact(&m.CRLPEM, &m.CRLSHA384, "crl")
	compact(&m.NextCAPEM, &m.NextCASHA384, "next")
	compact(&m.NextCRLPEM, &m.NextCRLSHA384, "nextcrl")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", etag(m.Version))
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_ = json.NewEncoder(zw).Encode(m)
		_ = zw.Close()
		return
	}
	_ = json.NewEncoder(w).Encode(m)
}

func (s *Server) endpoints(w http.ResponseWriter, r *http.Request) {
	st, err := s.state()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	name, ok := s.caller(st, r)
	if !ok {
		http.Error(w, "unknown caller", http.StatusForbidden)
		return
	}
	var req struct {
		// absent: unchanged (a node that only reports its capabilities)
		Endpoints []string `json:"endpoints"`
		// absent (older agents): unchanged
		Mediation *bool `json:"mediation"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for _, e := range req.Endpoints {
		if _, err := netip.ParseAddrPort(e); err != nil {
			if _, err := netip.ParseAddr(e); err != nil {
				http.Error(w, "bad endpoint "+e, http.StatusBadRequest)
				return
			}
		}
	}
	if err := st.UpdateEndpoints(name, req.Endpoints, req.Mediation); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Handler returns the API mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/netmap", s.netmap)
	mux.HandleFunc("POST /v1/endpoints", s.endpoints)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	if !s.NoAdmin {
		s.adminRoutes(mux, false) // inside the mesh: members of group:admins
		s.ssoRoutes(mux)
	}
	return mux
}

// ListenAdmin serves the admin UI/API to local users on addr (keep it on
// 127.0.0.1: anyone who can reach it is an administrator).
func (s *Server) ListenAdmin(addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return err
	}
	if !ap.Addr().IsLoopback() && s.LocalAdmin == nil {
		return fmt.Errorf("admin listener %s: a non-loopback address needs the local admin password (PQMESH_ADMIN_PASSWORD or --admin-password-file); inside the mesh, use the overlay address", addr)
	}
	srv := &http.Server{Addr: addr, Handler: s.AdminHandler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	if s.LocalAdmin != nil {
		log.Printf("pqmesh-control: admin UI on http://%s/admin/ (sign in as %q)", addr, s.LocalAdmin.User)
	} else {
		log.Printf("pqmesh-control: admin UI for local users on http://%s/admin/", addr)
	}
	return srv.ListenAndServe()
}

// ListenAndServe serves on addr (must be the control overlay IP:port).
func (s *Server) ListenAndServe(addr string) error {
	srv := &http.Server{Addr: addr, Handler: s.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		// Long-polls are held for up to MaxWait before the response is written.
		WriteTimeout: s.maxWait() + time.Minute,
		// Agents re-poll straight away; keeping the connection open saves a
		// TCP handshake per poll over cellular links.
		IdleTimeout: 2 * time.Minute}
	// At boot the overlay address appears only once pqmeshd has applied the
	// netmap: wait for it rather than exit and be restarted.
	var ln net.Listener
	var err error
	for i := 0; ; i++ {
		if ln, err = net.Listen("tcp", addr); err == nil || !errors.Is(err, syscall.EADDRNOTAVAIL) || i >= 120 {
			break
		}
		if i == 0 {
			log.Printf("pqmesh-control: waiting for the overlay address %s (assigned by pqmeshd)", addr)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	log.Printf("pqmesh-control: serving on %s (overlay only, long-poll up to %s)", addr, s.maxWait())
	return srv.Serve(ln)
}

// recordSeen notes which CA and certificate a device holds (from the
// fingerprints of its long-poll), for CA rollover progress.
func (s *Server) recordSeen(st *State, name string, q url.Values) {
	if q.Get("cert") == "" {
		return
	}
	if err := st.RecordSeen(name, SeenEntry{CA: q.Get("ca"), Next: q.Get("next"), Cert: q.Get("cert"), At: time.Now().UTC()}); err != nil {
		log.Printf("record %s: %v", name, err)
	}
}
