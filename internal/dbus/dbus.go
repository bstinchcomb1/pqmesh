// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package dbus is the small part of the D-Bus protocol the Linux tray app
// needs: a session-bus connection (EXTERNAL auth), method calls and replies,
// signals, and serving method calls on exported objects. No dependencies.
package dbus

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
)

// ObjectPath and Signature are the D-Bus 'o' and 'g' types.
type (
	ObjectPath string
	Signature  string
)

// Variant is a 'v' value with its signature.
type Variant struct {
	Sig   string
	Value any
}

// MakeVariant picks the signature of common Go values.
func MakeVariant(v any) Variant {
	switch v.(type) {
	case string:
		return Variant{"s", v}
	case bool:
		return Variant{"b", v}
	case int32:
		return Variant{"i", v}
	case uint32:
		return Variant{"u", v}
	case ObjectPath:
		return Variant{"o", v}
	case []string:
		return Variant{"as", v}
	}
	panic(fmt.Sprintf("dbus: no variant signature for %T", v))
}

// Message types.
const (
	TypeCall   = 1
	TypeReturn = 2
	TypeError  = 3
	TypeSignal = 4
)

// Message is a decoded message.
type Message struct {
	Type        byte
	Serial      uint32
	ReplySerial uint32
	Path        ObjectPath
	Interface   string
	Member      string
	ErrorName   string
	Destination string
	Sender      string
	Sig         string
	Body        []any
}

// Handler serves a method call: the reply's signature and values, or an
// error (sent as a D-Bus error reply).
type Handler func(m *Message) (sig string, body []any, err error)

// Error is a D-Bus error reply.
type Error struct{ Name, Msg string }

func (e *Error) Error() string { return e.Name + ": " + e.Msg }

// Conn is a connection to a message bus.
type Conn struct {
	c       net.Conn
	r       *bufio.Reader
	wmu     sync.Mutex
	mu      sync.Mutex
	serial  uint32
	waiting map[uint32]chan *Message
	handler Handler
	Name    string // unique bus name
	closed  chan struct{}
}

// SessionBus connects to the session bus (DBUS_SESSION_BUS_ADDRESS, or
// $XDG_RUNTIME_DIR/bus) and calls Hello. h serves incoming method calls.
func SessionBus(h Handler) (*Conn, error) {
	addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if addr == "" {
		if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
			addr = "unix:path=" + d + "/bus"
		} else {
			return nil, errors.New("no session bus (DBUS_SESSION_BUS_ADDRESS is not set)")
		}
	}
	var path string
	for _, a := range strings.Split(addr, ";") {
		if !strings.HasPrefix(a, "unix:") {
			continue
		}
		for _, kv := range strings.Split(strings.TrimPrefix(a, "unix:"), ",") {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "path":
				path = unescape(v)
			case "abstract":
				path = "@" + unescape(v)
			}
		}
		if path != "" {
			break
		}
	}
	if path == "" {
		return nil, fmt.Errorf("unsupported bus address %q", addr)
	}
	nc, err := net.Dial("unix", path)
	if err != nil {
		return nil, err
	}
	c := &Conn{c: nc, r: bufio.NewReader(nc), waiting: map[uint32]chan *Message{}, handler: h, closed: make(chan struct{})}
	if err := c.auth(); err != nil {
		nc.Close()
		return nil, err
	}
	go c.readLoop()
	r, err := c.Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "")
	if err != nil {
		nc.Close()
		return nil, err
	}
	if len(r.Body) == 1 {
		c.Name, _ = r.Body[0].(string)
	}
	return c, nil
}

func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (c *Conn) auth() error {
	uid := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
	if _, err := c.c.Write([]byte("\x00AUTH EXTERNAL " + uid + "\r\n")); err != nil {
		return err
	}
	line, err := c.r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("dbus auth refused: %s", strings.TrimSpace(line))
	}
	_, err = c.c.Write([]byte("BEGIN\r\n"))
	return err
}

// Close closes the connection.
func (c *Conn) Close() error { return c.c.Close() }

// Done is closed when the connection ends.
func (c *Conn) Done() <-chan struct{} { return c.closed }

func (c *Conn) next() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.serial++
	return c.serial
}

// Call calls a method and waits for its reply.
func (c *Conn) Call(dest string, path ObjectPath, iface, member, sig string, args ...any) (*Message, error) {
	m := &Message{Type: TypeCall, Serial: c.next(), Destination: dest, Path: path, Interface: iface, Member: member, Sig: sig, Body: args}
	ch := make(chan *Message, 1)
	c.mu.Lock()
	c.waiting[m.Serial] = ch
	c.mu.Unlock()
	if err := c.send(m); err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		if r.Type == TypeError {
			msg := ""
			if len(r.Body) > 0 {
				msg, _ = r.Body[0].(string)
			}
			return nil, &Error{r.ErrorName, msg}
		}
		return r, nil
	case <-c.closed:
		return nil, errors.New("dbus connection closed")
	}
}

// Emit sends a signal.
func (c *Conn) Emit(path ObjectPath, iface, member, sig string, args ...any) error {
	return c.send(&Message{Type: TypeSignal, Serial: c.next(), Path: path, Interface: iface, Member: member, Sig: sig, Body: args})
}

func (c *Conn) send(m *Message) error {
	b, err := encodeMessage(m)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.c.Write(b)
	return err
}

func (c *Conn) readLoop() {
	defer close(c.closed)
	for {
		m, err := readMessage(c.r)
		if err != nil {
			return
		}
		switch m.Type {
		case TypeReturn, TypeError:
			c.mu.Lock()
			ch := c.waiting[m.ReplySerial]
			delete(c.waiting, m.ReplySerial)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
		case TypeCall:
			go c.serve(m)
		}
	}
}

func (c *Conn) serve(m *Message) {
	sig, body, err := "", []any(nil), error(nil)
	defer func() { // a malformed call must not take the program down
		if r := recover(); r != nil {
			_ = c.send(&Message{Type: TypeError, Serial: c.next(), ReplySerial: m.Serial, Destination: m.Sender,
				ErrorName: "org.freedesktop.DBus.Error.InvalidArgs", Sig: "s", Body: []any{fmt.Sprint(r)}})
		}
	}()
	if c.handler != nil {
		sig, body, err = c.handler(m)
	} else {
		err = &Error{"org.freedesktop.DBus.Error.UnknownMethod", "no handler"}
	}
	r := &Message{Serial: c.next(), ReplySerial: m.Serial, Destination: m.Sender}
	if err != nil {
		var de *Error
		if !errors.As(err, &de) {
			de = &Error{"org.freedesktop.DBus.Error.Failed", err.Error()}
		}
		r.Type, r.ErrorName, r.Sig, r.Body = TypeError, de.Name, "s", []any{de.Msg}
	} else {
		r.Type, r.Sig, r.Body = TypeReturn, sig, body
	}
	_ = c.send(r)
}

// ---- wire format ---------------------------------------------------------

type encoder struct {
	b   bytes.Buffer
	ord binary.ByteOrder
}

func (e *encoder) pad(n int) {
	for e.b.Len()%n != 0 {
		e.b.WriteByte(0)
	}
}

func (e *encoder) u32(v uint32) {
	e.pad(4)
	var t [4]byte
	e.ord.PutUint32(t[:], v)
	e.b.Write(t[:])
}

// splitSig returns the first complete type in sig and the rest.
func splitSig(sig string) (string, string, error) {
	if sig == "" {
		return "", "", errors.New("empty signature")
	}
	switch sig[0] {
	case 'a':
		t, rest, err := splitSig(sig[1:])
		return "a" + t, rest, err
	case '(', '{':
		closeCh := byte(')')
		if sig[0] == '{' {
			closeCh = '}'
		}
		depth := 0
		for i := 0; i < len(sig); i++ {
			switch sig[i] {
			case '(', '{':
				depth++
			case ')', '}':
				depth--
			}
			if depth == 0 {
				if sig[i] != closeCh {
					return "", "", fmt.Errorf("bad signature %q", sig)
				}
				return sig[:i+1], sig[i+1:], nil
			}
		}
		return "", "", fmt.Errorf("unbalanced signature %q", sig)
	}
	return sig[:1], sig[1:], nil
}

func align(t byte) int {
	switch t {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'x', 't', 'd', '(', '{':
		return 8
	}
	return 4
}

func (e *encoder) value(sig string, v any) error {
	switch sig[0] {
	case 'y':
		x, ok := v.(byte)
		if !ok {
			return fmt.Errorf("want byte for y, got %T", v)
		}
		e.b.WriteByte(x)
	case 'b':
		x, ok := v.(bool)
		if !ok {
			return fmt.Errorf("want bool for b, got %T", v)
		}
		var u uint32
		if x {
			u = 1
		}
		e.u32(u)
	case 'i':
		x, ok := v.(int32)
		if !ok {
			return fmt.Errorf("want int32 for i, got %T", v)
		}
		e.u32(uint32(x))
	case 'u':
		x, ok := v.(uint32)
		if !ok {
			return fmt.Errorf("want uint32 for u, got %T", v)
		}
		e.u32(x)
	case 's', 'o':
		var s string
		switch x := v.(type) {
		case string:
			s = x
		case ObjectPath:
			s = string(x)
		default:
			return fmt.Errorf("want string for %c, got %T", sig[0], v)
		}
		e.u32(uint32(len(s)))
		e.b.WriteString(s)
		e.b.WriteByte(0)
	case 'g':
		var s string
		switch x := v.(type) {
		case string:
			s = x
		case Signature:
			s = string(x)
		}
		e.b.WriteByte(byte(len(s)))
		e.b.WriteString(s)
		e.b.WriteByte(0)
	case 'v':
		x, ok := v.(Variant)
		if !ok {
			return fmt.Errorf("want Variant for v, got %T", v)
		}
		if err := e.value("g", x.Sig); err != nil {
			return err
		}
		return e.value(x.Sig, x.Value)
	case 'a':
		elem := sig[1:]
		e.u32(0)
		lenAt := e.b.Len() - 4
		e.pad(align(elem[0]))
		start := e.b.Len()
		var items []any
		switch x := v.(type) {
		case []any:
			items = x
		case []string:
			for _, s := range x {
				items = append(items, s)
			}
		case []byte:
			e.b.Write(x)
		case []int32:
			for _, i := range x {
				items = append(items, i)
			}
		case map[string]Variant: // a{sv}
			for k, val := range x {
				items = append(items, []any{k, val})
			}
		case nil:
		default:
			return fmt.Errorf("want a slice for %s, got %T", sig, v)
		}
		for _, it := range items {
			if err := e.value(elem, it); err != nil {
				return err
			}
		}
		e.ord.PutUint32(e.b.Bytes()[lenAt:], uint32(e.b.Len()-start))
	case '(', '{':
		e.pad(8)
		fields, ok := v.([]any)
		if !ok {
			return fmt.Errorf("want []any for %s, got %T", sig, v)
		}
		inner := sig[1 : len(sig)-1]
		for _, f := range fields {
			t, rest, err := splitSig(inner)
			if err != nil {
				return err
			}
			if err := e.value(t, f); err != nil {
				return err
			}
			inner = rest
		}
	default:
		return fmt.Errorf("dbus: type %c not supported", sig[0])
	}
	return nil
}

func encodeMessage(m *Message) ([]byte, error) {
	var fields []any
	add := func(code byte, sig string, v any) { fields = append(fields, []any{code, Variant{sig, v}}) }
	if m.Path != "" {
		add(1, "o", m.Path)
	}
	if m.Interface != "" {
		add(2, "s", m.Interface)
	}
	if m.Member != "" {
		add(3, "s", m.Member)
	}
	if m.ErrorName != "" {
		add(4, "s", m.ErrorName)
	}
	if m.ReplySerial != 0 {
		add(5, "u", m.ReplySerial)
	}
	if m.Destination != "" {
		add(6, "s", m.Destination)
	}
	if m.Sig != "" {
		add(8, "g", Signature(m.Sig))
	}
	body := &encoder{ord: binary.LittleEndian}
	sig := m.Sig
	for _, v := range m.Body {
		t, rest, err := splitSig(sig)
		if err != nil {
			return nil, err
		}
		if err := body.value(t, v); err != nil {
			return nil, err
		}
		sig = rest
	}
	h := &encoder{ord: binary.LittleEndian}
	h.b.Write([]byte{'l', m.Type, 0, 1})
	h.u32(uint32(body.b.Len()))
	h.u32(m.Serial)
	if err := h.value("a(yv)", fields); err != nil {
		return nil, err
	}
	h.pad(8)
	return append(h.b.Bytes(), body.b.Bytes()...), nil
}

type decoder struct {
	b   []byte
	off int
	ord binary.ByteOrder
}

func (d *decoder) pad(n int) error {
	for d.off%n != 0 {
		d.off++
	}
	if d.off > len(d.b) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func (d *decoder) u32() (uint32, error) {
	if err := d.pad(4); err != nil {
		return 0, err
	}
	if d.off+4 > len(d.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := d.ord.Uint32(d.b[d.off:])
	d.off += 4
	return v, nil
}

func (d *decoder) value(sig string, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("dbus: nesting too deep")
	}
	switch sig[0] {
	case 'y':
		if d.off >= len(d.b) {
			return nil, io.ErrUnexpectedEOF
		}
		d.off++
		return d.b[d.off-1], nil
	case 'b':
		v, err := d.u32()
		return v != 0, err
	case 'i':
		v, err := d.u32()
		return int32(v), err
	case 'u':
		return d.u32()
	case 'n', 'q':
		if err := d.pad(2); err != nil || d.off+2 > len(d.b) {
			return nil, io.ErrUnexpectedEOF
		}
		d.off += 2
		return uint16(d.ord.Uint16(d.b[d.off-2:])), nil
	case 'x', 't', 'd':
		if err := d.pad(8); err != nil || d.off+8 > len(d.b) {
			return nil, io.ErrUnexpectedEOF
		}
		d.off += 8
		return d.ord.Uint64(d.b[d.off-8:]), nil
	case 's', 'o':
		n, err := d.u32()
		if err != nil {
			return nil, err
		}
		if d.off+int(n)+1 > len(d.b) {
			return nil, io.ErrUnexpectedEOF
		}
		s := string(d.b[d.off : d.off+int(n)])
		d.off += int(n) + 1
		if sig[0] == 'o' {
			return ObjectPath(s), nil
		}
		return s, nil
	case 'g':
		if d.off >= len(d.b) {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(d.b[d.off])
		if d.off+1+n+1 > len(d.b) {
			return nil, io.ErrUnexpectedEOF
		}
		s := string(d.b[d.off+1 : d.off+1+n])
		d.off += n + 2
		return Signature(s), nil
	case 'v':
		g, err := d.value("g", depth+1)
		if err != nil {
			return nil, err
		}
		s := string(g.(Signature))
		if s == "" {
			return nil, errors.New("empty variant signature")
		}
		v, err := d.value(s, depth+1)
		return Variant{s, v}, err
	case 'a':
		n, err := d.u32()
		if err != nil {
			return nil, err
		}
		if n > 1<<26 {
			return nil, errors.New("dbus: array too long")
		}
		elem := sig[1:]
		if err := d.pad(align(elem[0])); err != nil {
			return nil, err
		}
		end := d.off + int(n)
		if end > len(d.b) {
			return nil, io.ErrUnexpectedEOF
		}
		t, _, err := splitSig(elem)
		if err != nil {
			return nil, err
		}
		var out []any
		for d.off < end {
			v, err := d.value(t, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case '(', '{':
		if err := d.pad(8); err != nil {
			return nil, err
		}
		inner := sig[1 : len(sig)-1]
		var out []any
		for inner != "" {
			t, rest, err := splitSig(inner)
			if err != nil {
				return nil, err
			}
			v, err := d.value(t, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			inner = rest
		}
		return out, nil
	}
	return nil, fmt.Errorf("dbus: type %c not supported", sig[0])
}

func readMessage(r io.Reader) (*Message, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, err
	}
	var ord binary.ByteOrder = binary.LittleEndian
	if fixed[0] == 'B' {
		ord = binary.BigEndian
	} else if fixed[0] != 'l' {
		return nil, errors.New("dbus: bad endianness")
	}
	bodyLen, fieldsLen := ord.Uint32(fixed[4:]), ord.Uint32(fixed[12:])
	if bodyLen > 1<<27 || fieldsLen > 1<<26 {
		return nil, errors.New("dbus: message too large")
	}
	hdrLen := 16 + int(fieldsLen)
	padded := (hdrLen + 7) &^ 7
	rest := make([]byte, padded-16+int(bodyLen))
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	all := append(fixed[:], rest...)
	m := &Message{Type: fixed[1], Serial: ord.Uint32(fixed[8:])}
	d := &decoder{b: all[:hdrLen], off: 12, ord: ord}
	fv, err := d.value("a(yv)", 0)
	if err != nil {
		return nil, err
	}
	for _, f := range fv.([]any) {
		p := f.([]any)
		code, val := p[0].(byte), p[1].(Variant).Value
		switch code {
		case 1:
			m.Path, _ = val.(ObjectPath)
		case 2:
			m.Interface, _ = val.(string)
		case 3:
			m.Member, _ = val.(string)
		case 4:
			m.ErrorName, _ = val.(string)
		case 5:
			m.ReplySerial, _ = val.(uint32)
		case 6:
			m.Destination, _ = val.(string)
		case 7:
			m.Sender, _ = val.(string)
		case 8:
			if s, ok := val.(Signature); ok {
				m.Sig = string(s)
			}
		}
	}
	bd := &decoder{b: all[padded:], ord: ord}
	sig := m.Sig
	for sig != "" {
		t, r2, err := splitSig(sig)
		if err != nil {
			return nil, err
		}
		v, err := bd.value(t, 0)
		if err != nil {
			return nil, err
		}
		m.Body = append(m.Body, v)
		sig = r2
	}
	return m, nil
}
