// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package localapi is the agent's local control interface: the CLI and the
// tray / menu-bar apps use it to show status, connect and disconnect, and
// enrol (join token or browser sign-in).
//
// It is HTTP on a loopback address with a bearer token. The token and the
// address are in a file only local users can read (Linux: group pqmesh;
// macOS: group admin; Windows: C:\ProgramData\pqmesh, readable by local
// users). Browsers cannot read that file, and the server refuses requests
// whose Host is not the loopback address, so web pages cannot drive it.
package localapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// DefaultAddr is where the local API listens.
const DefaultAddr = "127.0.0.1:41112"

// DefaultTokenFile is where the agent writes the address and token.
func DefaultTokenFile() string {
	if p := os.Getenv("PQMESH_LOCALAPI_TOKEN"); p != "" { // tests, unusual layouts
		return p
	}
	switch runtime.GOOS {
	case "windows":
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "pqmesh", "localapi.json")
	case "darwin":
		return "/var/run/pqmesh/localapi.json"
	default:
		return "/run/pqmesh/localapi.json"
	}
}

// States of the agent.
const (
	NeedsLogin   = "needs-login"  // not enrolled: join with a token or sign in
	Starting     = "starting"     // enrolled, charon not ready yet
	Connected    = "connected"    // tunnels configured
	Disconnected = "disconnected" // the user disconnected
)

// Status is what the tray shows.
type Status struct {
	State     string     `json:"state"`
	Version   string     `json:"version"`
	Name      string     `json:"name,omitempty"`
	OverlayIP string     `json:"overlay_ip,omitempty"`
	ControlUp bool       `json:"control_up"` // the tunnel to the control node is established
	Peers     []Peer     `json:"peers,omitempty"`
	Routes    []string   `json:"routes,omitempty"` // networks reachable through the mesh
	DNS       []string   `json:"dns,omitempty"`    // split-DNS domains
	Login     *LoginInfo `json:"login,omitempty"`  // a browser sign-in in progress
	Error     string     `json:"error,omitempty"`  // the last problem, for the user
	LoginLink string     `json:"login_link,omitempty"`
}

// Peer is one mesh peer.
type Peer struct {
	Name       string   `json:"name"`
	OverlayIP  string   `json:"overlay_ip"`
	State      string   `json:"state"` // established, connecting, idle
	Endpoint   string   `json:"endpoint,omitempty"`
	Since      string   `json:"since,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	Algorithms string   `json:"algorithms,omitempty"`
}

// LoginInfo is a browser sign-in waiting for the user.
type LoginInfo struct {
	URL     string `json:"url"`
	Started string `json:"started"`
}

// Backend is the agent's side.
type Backend interface {
	Status(ctx context.Context) Status
	Connect(ctx context.Context) error
	Disconnect(ctx context.Context) error
	// Join enrols with a join token.
	Join(ctx context.Context, token, name string) error
	// Login starts a browser sign-in and returns the URL to open; link may be
	// empty when the agent already knows its control node.
	Login(ctx context.Context, link, name string) (string, error)
}

type tokenFile struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

// Serve runs the local API until ctx ends. token is a random secret from the
// FIPS provider's DRBG (hex); it is written with addr to tokenPath.
func Serve(ctx context.Context, b Backend, addr, tokenPath, token string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("local API: %w", err)
	}
	if err := writeTokenFile(tokenPath, tokenFile{Addr: ln.Addr().String(), Token: token}); err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{Handler: Handler(b, ln.Addr().String(), token), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 2 * time.Minute}
	go func() { <-ctx.Done(); _ = srv.Close(); _ = os.Remove(tokenPath) }()
	err = srv.Serve(ln)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func writeTokenFile(path string, t tokenFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(t)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		// local users of the client group may read it
		group := "pqmesh"
		g, err := user.LookupGroup(group)
		if err != nil && runtime.GOOS == "darwin" {
			g, err = user.LookupGroup("admin")
		}
		if err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil {
				if err := os.Chown(tmp, 0, gid); err != nil {
					// e.g. a service without CAP_CHOWN: root-only then
					log.Printf("local API: %s stays readable by root only: %v", path, err)
				} else {
					_ = os.Chmod(tmp, 0o640)
				}
			}
		}
	}
	return os.Rename(tmp, path)
}

// Handler serves the API (exported for tests).
func Handler(b Backend, hostport, token string) http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /localapi/v1/status", func(w http.ResponseWriter, r *http.Request) {
		reply(w, b.Status(r.Context()), nil)
	})
	mux.HandleFunc("POST /localapi/v1/connect", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]bool{"ok": true}, b.Connect(r.Context()))
	})
	mux.HandleFunc("POST /localapi/v1/disconnect", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]bool{"ok": true}, b.Disconnect(r.Context()))
	})
	mux.HandleFunc("POST /localapi/v1/join", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Token, Name string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in); err != nil {
			reply(w, nil, errors.New("bad request"))
			return
		}
		reply(w, map[string]bool{"ok": true}, b.Join(r.Context(), in.Token, in.Name))
	})
	mux.HandleFunc("POST /localapi/v1/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Link, Name string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in); err != nil {
			reply(w, nil, errors.New("bad request"))
			return
		}
		u, err := b.Login(r.Context(), in.Link, in.Name)
		reply(w, map[string]string{"url": u}, err)
	})
	want := "Bearer " + token
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// DNS rebinding: a web page may make the browser connect here under
		// another name; it cannot send the right Host and token.
		if h := r.Host; h != hostport && h != strings.Replace(hostport, "127.0.0.1", "localhost", 1) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Client talks to a running agent.
type Client struct {
	addr, token string
	hc          *http.Client
}

// Dial reads the token file (DefaultTokenFile if path is empty).
func Dial(path string) (*Client, error) {
	if path == "" {
		path = DefaultTokenFile()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsPermission(err) {
			return nil, fmt.Errorf("cannot read %s: run as administrator, or join the pqmesh group", path)
		}
		return nil, fmt.Errorf("the pqmesh agent is not running (%v)", err)
	}
	var t tokenFile
	if err := json.Unmarshal(b, &t); err != nil || t.Addr == "" || t.Token == "" {
		return nil, fmt.Errorf("%s: unreadable", path)
	}
	return &Client{addr: t.Addr, token: t.Token, hc: &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{Proxy: nil}}}, nil
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.addr+"/localapi/v1/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("the pqmesh agent does not answer: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("agent: HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (Status, error) {
	var s Status
	return s, c.do(ctx, http.MethodGet, "status", nil, &s)
}
func (c *Client) Connect(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "connect", nil, nil)
}
func (c *Client) Disconnect(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "disconnect", nil, nil)
}
func (c *Client) Join(ctx context.Context, token, name string) error {
	return c.do(ctx, http.MethodPost, "join", map[string]string{"Token": token, "Name": name}, nil)
}
func (c *Client) Login(ctx context.Context, link, name string) (string, error) {
	var out struct{ URL string }
	err := c.do(ctx, http.MethodPost, "login", map[string]string{"Link": link, "Name": name}, &out)
	return out.URL, err
}

// NewToken makes a token from random bytes (callers use the FIPS DRBG).
func NewToken(random []byte) string { return hex.EncodeToString(random) }
