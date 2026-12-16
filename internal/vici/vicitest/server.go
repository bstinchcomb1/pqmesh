// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package vicitest provides an in-memory fake charon VICI server for tests.
package vicitest

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"

	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

// Server is a fake charon that remembers loaded connections.
type Server struct {
	URI     string
	Plugins []string
	SAs     map[string]*vici.Message // conn name -> list-sa entry

	mu    sync.Mutex
	Conns map[string]*vici.Message
	Keys  int
	CAs   int
	Calls []string
	// Terminated lists the CHILD_SA unique IDs closed with terminate child-id.
	Terminated []string
	// Initiated lists "ike/child" for every initiate command.
	Initiated []string
	ln        net.Listener
}

// New starts a fake server on a temporary unix socket.
func New(t *testing.T) *Server {
	t.Helper()
	// a short directory: macOS limits Unix socket paths to 104 bytes, and
	// t.TempDir() includes the (long) test name
	dir, err := os.MkdirTemp("", "vici")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "charon.vici")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{URI: "unix://" + p, Conns: map[string]*vici.Message{}, SAs: map[string]*vici.Message{},
		Plugins: []string{"charon", "openssl", "kernel-libipsec", "kernel-netlink", "vici"}, ln: ln}
	t.Cleanup(func() { ln.Close() })
	go s.serve()
	return s
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func write(c net.Conn, typ byte, name string, m *vici.Message) {
	var body []byte
	if m != nil {
		body, _ = m.Encode()
	}
	hdr := []byte{typ}
	if name != "" {
		hdr = append(hdr, byte(len(name)))
		hdr = append(hdr, name...)
	}
	l := make([]byte, 4)
	binary.BigEndian.PutUint32(l, uint32(len(hdr)+len(body)))
	_, _ = c.Write(append(append(l, hdr...), body...))
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	for {
		var l [4]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		buf := make([]byte, binary.BigEndian.Uint32(l[:]))
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		typ := buf[0]
		name := string(buf[2 : 2+int(buf[1])])
		msg, _ := vici.Decode(buf[2+int(buf[1]):])
		switch typ {
		case 3, 4: // event (un)register
			write(c, 5, "", nil)
		case 0:
			s.mu.Lock()
			s.Calls = append(s.Calls, name)
			resp := vici.NewMessage().Set("success", "yes")
			switch name {
			case "load-key":
				s.Keys++
			case "load-cert":
				s.CAs++
			case "load-conn":
				for _, k := range msg.Keys() {
					s.Conns[k] = msg.Sub(k)
				}
			case "unload-conn":
				delete(s.Conns, msg.Str("name"))
			case "terminate":
				if id := msg.Str("child-id"); id != "" {
					s.Terminated = append(s.Terminated, id)
					break
				}
				if s.SAs[msg.Str("ike")] == nil {
					resp = vici.NewMessage().Set("success", "no").Set("errmsg", "no matching SAs")
				}
				delete(s.SAs, msg.Str("ike"))
			case "get-conns":
				names := make([]string, 0, len(s.Conns))
				for n := range s.Conns {
					names = append(names, n)
				}
				sort.Strings(names)
				resp = vici.NewMessage().Set("conns", names)
			case "stats":
				resp = vici.NewMessage().Set("plugins", s.Plugins)
			case "initiate":
				s.Initiated = append(s.Initiated, msg.Str("ike")+"/"+msg.Str("child"))
				if s.SAs[msg.Str("ike")] == nil {
					s.SAs[msg.Str("ike")] = vici.NewMessage().Set("state", "CONNECTING")
				}
			case "list-sas":
				for n, sa := range s.SAs {
					write(c, 7, "list-sa", vici.NewMessage().Set(n, sa))
				}
				resp = vici.NewMessage()
			}
			s.mu.Unlock()
			write(c, 1, "", resp)
		}
	}
}

// ConnNames returns loaded connection names, sorted.
func (s *Server) ConnNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := make([]string, 0, len(s.Conns))
	for k := range s.Conns {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}
