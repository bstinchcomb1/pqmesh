// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package vici

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	child := NewMessage().Set("esp_proposals", []string{"aes256gcm16-mlkem1024"}).Set("mode", "tunnel")
	m := NewMessage().
		Set("version", "2").
		Set("proposals", []string{"aes256gcm16-prfsha384-ecp384-ke1_mlkem1024"}).
		Set("children", NewMessage().Set("mesh", child)).
		Set("empty", []string{})

	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if d.String() != m.String() {
		t.Fatalf("round trip mismatch:\n%s\n---\n%s", m, d)
	}
	if got := d.Sub("children").Sub("mesh").List("esp_proposals")[0]; got != "aes256gcm16-mlkem1024" {
		t.Fatalf("got %q", got)
	}
	b2, _ := d.Encode()
	if !bytes.Equal(b, b2) {
		t.Fatal("re-encoding differs")
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	for _, in := range [][]byte{{elSectionStart, 3, 'a'}, {elKeyValue, 1, 'a', 0, 9, 'x'}, {9}, {elSectionEnd}} {
		if _, err := Decode(in); err == nil {
			t.Fatalf("expected error for % x", in)
		}
	}
}
