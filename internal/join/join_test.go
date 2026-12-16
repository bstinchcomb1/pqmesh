// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package join

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestTokenAndKeyEncoding(t *testing.T) {
	tok := Token{ID: bytes.Repeat([]byte{1}, 8), Seed: bytes.Repeat([]byte{2}, 32), CAHash: bytes.Repeat([]byte{3}, 48), Endpoint: "203.0.113.10:7444"}
	got, err := Parse(tok.String())
	if err != nil || got.Endpoint != tok.Endpoint || !bytes.Equal(got.Seed, tok.Seed) || !bytes.Equal(got.CAHash, tok.CAHash) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{"", "pqj1.", "pqj1.AAAA", "xyz." + tok.String()[5:], tok.String()[:40]} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
	evil := tok
	evil.Endpoint = "a b:7444"
	if _, err := Parse(evil.String()); err == nil {
		t.Error("endpoint with a space accepted")
	}
	seed, err := SeedFromPEM(KeyPEM(tok.Seed))
	if err != nil || !bytes.Equal(seed, tok.Seed) {
		t.Fatalf("key round trip: %v", err)
	}
}

func TestLimiter(t *testing.T) {
	l := &limiter{per: map[string]*window{}}
	now := time.Now()
	n := 0
	for i := 0; i < 20; i++ {
		if l.allow("192.0.2.1", now) {
			n++
		}
	}
	if n != 10 {
		t.Fatalf("%d attempts allowed per minute, want 10", n)
	}
	if !l.allow("192.0.2.1", now.Add(61*time.Second)) {
		t.Fatal("not reset after a minute")
	}
}

func TestDefaultName(t *testing.T) {
	n := DefaultName()
	if n == "" || len(n) > 63 || strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" || n[0] == '-' {
		t.Fatalf("DefaultName() = %q", n)
	}
}
