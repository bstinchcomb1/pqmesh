// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package vici

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Packet types.
const (
	pktCmdRequest      = 0
	pktCmdResponse     = 1
	pktCmdUnknown      = 2
	pktEventRegister   = 3
	pktEventUnregister = 4
	pktEventConfirm    = 5
	pktEventUnknown    = 6
	pktEvent           = 7
)

// DefaultURI is charon's default VICI socket on Unix. pqmesh's strongswan.conf
// moves it under /run/pqmesh; Windows builds of charon-svc use tcp://127.0.0.1:4502.
const DefaultURI = "unix:///run/pqmesh/charon.vici"

// Client is a synchronous VICI session. It is safe for use by one goroutine
// at a time (calls are serialized with a mutex).
type Client struct {
	mu   sync.Mutex
	conn net.Conn
}

// Dial connects to a VICI URI ("unix:///path" or "tcp://host:port").
// IsUnavailable reports whether err means charon is not (yet) listening:
// its socket does not exist or refuses connections.
func IsUnavailable(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

func Dial(uri string) (*Client, error) {
	var network, addr string
	switch {
	case strings.HasPrefix(uri, "unix://"):
		network, addr = "unix", strings.TrimPrefix(uri, "unix://")
	case strings.HasPrefix(uri, "tcp://"):
		network, addr = "tcp", strings.TrimPrefix(uri, "tcp://")
	default:
		return nil, fmt.Errorf("vici: unsupported URI %q", uri)
	}
	c, err := net.DialTimeout(network, addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return &Client{conn: c}, nil
}

// Close closes the session.
func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) writePacket(typ byte, name string, msg *Message) error {
	var body []byte
	if msg != nil {
		var err error
		if body, err = msg.Encode(); err != nil {
			return err
		}
	}
	hdr := []byte{typ}
	if name != "" {
		hdr = append(hdr, byte(len(name)))
		hdr = append(hdr, name...)
	}
	pkt := make([]byte, 4, 4+len(hdr)+len(body))
	binary.BigEndian.PutUint32(pkt, uint32(len(hdr)+len(body)))
	pkt = append(pkt, hdr...)
	pkt = append(pkt, body...)
	_, err := c.conn.Write(pkt)
	return err
}

type packet struct {
	typ  byte
	name string
	msg  *Message
}

func (c *Client) readPacket() (*packet, error) {
	var l [4]byte
	if _, err := io.ReadFull(c.conn, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n == 0 || n > 512*1024 {
		return nil, fmt.Errorf("vici: bad packet length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.conn, buf); err != nil {
		return nil, err
	}
	p := &packet{typ: buf[0]}
	rest := buf[1:]
	if p.typ == pktEvent {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, errors.New("vici: truncated event name")
		}
		p.name = string(rest[1 : 1+int(rest[0])])
		rest = rest[1+int(rest[0]):]
	}
	if p.typ == pktEvent || p.typ == pktCmdResponse {
		m, err := Decode(rest)
		if err != nil {
			return nil, err
		}
		p.msg = m
	}
	return p, nil
}

// Command sends a simple request and returns the response message.
func (c *Client) Command(cmd string, req *Message) (*Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.writePacket(pktCmdRequest, cmd, req); err != nil {
		return nil, err
	}
	for {
		p, err := c.readPacket()
		if err != nil {
			return nil, err
		}
		switch p.typ {
		case pktCmdResponse:
			return p.msg, p.msg.Err()
		case pktCmdUnknown:
			return nil, fmt.Errorf("vici: unknown command %q", cmd)
		case pktEvent:
			continue // stray event; ignore
		default:
			return nil, fmt.Errorf("vici: unexpected packet type %d", p.typ)
		}
	}
}

// Streamed issues a command that streams its results as events (list-sas,
// list-conns, list-certs, ...). It returns all event messages.
func (c *Client) Streamed(cmd, event string, req *Message) ([]*Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.register(pktEventRegister, event); err != nil {
		return nil, err
	}
	defer c.register(pktEventUnregister, event) //nolint:errcheck
	if err := c.writePacket(pktCmdRequest, cmd, req); err != nil {
		return nil, err
	}
	var out []*Message
	for {
		p, err := c.readPacket()
		if err != nil {
			return nil, err
		}
		switch p.typ {
		case pktEvent:
			if p.name == event {
				out = append(out, p.msg)
			}
		case pktCmdResponse:
			return out, p.msg.Err()
		case pktCmdUnknown:
			return nil, fmt.Errorf("vici: unknown command %q", cmd)
		default:
			return nil, fmt.Errorf("vici: unexpected packet type %d", p.typ)
		}
	}
}

func (c *Client) register(typ byte, event string) error {
	if err := c.writePacket(typ, event, nil); err != nil {
		return err
	}
	p, err := c.readPacket()
	if err != nil {
		return err
	}
	switch p.typ {
	case pktEventConfirm:
		return nil
	case pktEventUnknown:
		return fmt.Errorf("vici: unknown event %q", event)
	}
	return fmt.Errorf("vici: unexpected packet type %d on (un)register", p.typ)
}
