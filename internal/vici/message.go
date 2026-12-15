// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package vici is a small, dependency-free client for strongSwan's VICI
// control protocol. pqmesh deliberately avoids third-party Go modules in the
// control path so the whole supply chain can be audited; this package only
// speaks the wire format and does no cryptography.
//
// Wire format reference: src/libcharon/plugins/vici/README.md in strongSwan.
package vici

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Message element types.
const (
	elSectionStart = 1
	elSectionEnd   = 2
	elKeyValue     = 3
	elListStart    = 4
	elListItem     = 5
	elListEnd      = 6
)

// Message is an ordered VICI message. Values are string, []string or *Message.
type Message struct {
	keys []string
	vals map[string]any
}

// NewMessage returns an empty message.
func NewMessage() *Message { return &Message{vals: map[string]any{}} }

// Set adds or replaces a key. v must be string, []string or *Message.
func (m *Message) Set(k string, v any) *Message {
	switch v.(type) {
	case string, []string, *Message:
	default:
		panic(fmt.Sprintf("vici: unsupported value type %T for %q", v, k))
	}
	if _, ok := m.vals[k]; !ok {
		m.keys = append(m.keys, k)
	}
	m.vals[k] = v
	return m
}

// Clone returns a deep copy.
func (m *Message) Clone() *Message {
	c := NewMessage()
	for _, k := range m.keys {
		switch v := m.vals[k].(type) {
		case *Message:
			c.Set(k, v.Clone())
		case []string:
			c.Set(k, append([]string(nil), v...))
		default:
			c.Set(k, v)
		}
	}
	return c
}

// Keys returns the keys in insertion (wire) order.
func (m *Message) Keys() []string { return append([]string(nil), m.keys...) }

// Get returns the raw value.
func (m *Message) Get(k string) (any, bool) { v, ok := m.vals[k]; return v, ok }

// Str returns a string value or "".
func (m *Message) Str(k string) string { s, _ := m.vals[k].(string); return s }

// List returns a list value (a single string is promoted to a 1-element list).
func (m *Message) List(k string) []string {
	switch v := m.vals[k].(type) {
	case []string:
		return v
	case string:
		return []string{v}
	}
	return nil
}

// Sub returns a sub-section or nil.
func (m *Message) Sub(k string) *Message { s, _ := m.vals[k].(*Message); return s }

// Err returns the error carried in a command response, if any.
func (m *Message) Err() error {
	if v := m.Str("success"); v == "no" {
		return fmt.Errorf("vici: %s", m.Str("errmsg"))
	}
	return nil
}

// String renders the message as a swanctl-like tree (stable for tests/logs).
func (m *Message) String() string {
	var b strings.Builder
	m.dump(&b, 0)
	return b.String()
}

func (m *Message) dump(b *strings.Builder, ind int) {
	pad := strings.Repeat("  ", ind)
	for _, k := range m.keys {
		switch v := m.vals[k].(type) {
		case string:
			fmt.Fprintf(b, "%s%s = %s\n", pad, k, v)
		case []string:
			fmt.Fprintf(b, "%s%s = [%s]\n", pad, k, strings.Join(v, ", "))
		case *Message:
			fmt.Fprintf(b, "%s%s {\n", pad, k)
			v.dump(b, ind+1)
			fmt.Fprintf(b, "%s}\n", pad)
		}
	}
}

// Encode serializes the message body.
func (m *Message) Encode() ([]byte, error) {
	var b bytes.Buffer
	if err := m.encode(&b); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func putName(b *bytes.Buffer, n string) error {
	if len(n) == 0 || len(n) > 255 {
		return fmt.Errorf("vici: invalid name length %d", len(n))
	}
	b.WriteByte(byte(len(n)))
	b.WriteString(n)
	return nil
}

func putValue(b *bytes.Buffer, v string) error {
	if len(v) > 65535 {
		return errors.New("vici: value too long")
	}
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(v)))
	b.Write(l[:])
	b.WriteString(v)
	return nil
}

func (m *Message) encode(b *bytes.Buffer) error {
	for _, k := range m.keys {
		switch v := m.vals[k].(type) {
		case string:
			b.WriteByte(elKeyValue)
			if err := putName(b, k); err != nil {
				return err
			}
			if err := putValue(b, v); err != nil {
				return err
			}
		case []string:
			b.WriteByte(elListStart)
			if err := putName(b, k); err != nil {
				return err
			}
			for _, it := range v {
				b.WriteByte(elListItem)
				if err := putValue(b, it); err != nil {
					return err
				}
			}
			b.WriteByte(elListEnd)
		case *Message:
			b.WriteByte(elSectionStart)
			if err := putName(b, k); err != nil {
				return err
			}
			if err := v.encode(b); err != nil {
				return err
			}
			b.WriteByte(elSectionEnd)
		}
	}
	return nil
}

// Decode parses a message body.
func Decode(data []byte) (*Message, error) {
	r := &reader{data: data}
	m, err := r.section(true)
	if err != nil {
		return nil, err
	}
	return m, nil
}

type reader struct {
	data []byte
	off  int
}

func (r *reader) byte() (byte, error) {
	if r.off >= len(r.data) {
		return 0, errors.New("vici: truncated message")
	}
	c := r.data[r.off]
	r.off++
	return c, nil
}

func (r *reader) name() (string, error) {
	l, err := r.byte()
	if err != nil {
		return "", err
	}
	if r.off+int(l) > len(r.data) {
		return "", errors.New("vici: truncated name")
	}
	s := string(r.data[r.off : r.off+int(l)])
	r.off += int(l)
	return s, nil
}

func (r *reader) value() (string, error) {
	if r.off+2 > len(r.data) {
		return "", errors.New("vici: truncated value length")
	}
	l := int(binary.BigEndian.Uint16(r.data[r.off:]))
	r.off += 2
	if r.off+l > len(r.data) {
		return "", errors.New("vici: truncated value")
	}
	s := string(r.data[r.off : r.off+l])
	r.off += l
	return s, nil
}

func (r *reader) section(top bool) (*Message, error) {
	m := NewMessage()
	for {
		if r.off >= len(r.data) {
			if top {
				return m, nil
			}
			return nil, errors.New("vici: unterminated section")
		}
		t, _ := r.byte()
		switch t {
		case elSectionEnd:
			if top {
				return nil, errors.New("vici: unexpected section end")
			}
			return m, nil
		case elSectionStart:
			n, err := r.name()
			if err != nil {
				return nil, err
			}
			s, err := r.section(false)
			if err != nil {
				return nil, err
			}
			m.Set(n, s)
		case elKeyValue:
			n, err := r.name()
			if err != nil {
				return nil, err
			}
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			m.Set(n, v)
		case elListStart:
			n, err := r.name()
			if err != nil {
				return nil, err
			}
			var items []string
		list:
			for {
				it, err := r.byte()
				if err != nil {
					return nil, err
				}
				switch it {
				case elListItem:
					v, err := r.value()
					if err != nil {
						return nil, err
					}
					items = append(items, v)
				case elListEnd:
					break list
				default:
					return nil, fmt.Errorf("vici: unexpected element %d in list", it)
				}
			}
			if items == nil {
				items = []string{}
			}
			m.Set(n, items)
		default:
			return nil, fmt.Errorf("vici: unknown element type %d", t)
		}
	}
}

// SortedKeys is a helper for deterministic iteration in callers.
func SortedKeys(m *Message) []string {
	k := m.Keys()
	sort.Strings(k)
	return k
}
