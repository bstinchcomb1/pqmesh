// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package dbus

import (
	"bytes"
	"reflect"
	"testing"
)

// Messages survive encoding and decoding, including the nested types the
// tray uses (dbusmenu layouts, icon pixmaps, variants).
func TestRoundTrip(t *testing.T) {
	layout := []any{int32(0), map[string]Variant{"children-display": {"s", "submenu"}},
		[]any{Variant{"(ia{sv}av)", []any{int32(4), map[string]Variant{"label": {"s", "Connected"}, "toggle-state": {"i", int32(1)}}, []any{}}}}}
	pix := []any{[]any{int32(2), int32(1), []byte{0xff, 1, 2, 3, 0xff, 4, 5, 6}}}
	m := &Message{Type: TypeReturn, Serial: 7, ReplySerial: 3, Destination: ":1.5", Sig: "u(ia{sv}av)a(iiay)vas",
		Body: []any{uint32(9), layout, pix, Variant{"b", true}, []string{"a", "b"}}}
	b, err := encodeMessage(m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readMessage(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if got.Sig != m.Sig || got.ReplySerial != 3 || got.Destination != ":1.5" || len(got.Body) != 5 {
		t.Fatalf("header: %+v", got)
	}
	if got.Body[0] != uint32(9) || got.Body[3] != (Variant{"b", true}) {
		t.Fatalf("scalars: %#v", got.Body)
	}
	if !reflect.DeepEqual(got.Body[4], []any{"a", "b"}) {
		t.Fatalf("as: %#v", got.Body[4])
	}
	lay := got.Body[1].([]any)
	child := lay[2].([]any)[0].(Variant).Value.([]any)
	if child[0] != int32(4) {
		t.Fatalf("child id: %#v", child)
	}
	props := map[string]any{}
	for _, kv := range child[1].([]any) {
		p := kv.([]any)
		props[p[0].(string)] = p[1].(Variant).Value
	}
	if props["label"] != "Connected" || props["toggle-state"] != int32(1) {
		t.Fatalf("child props: %#v", props)
	}
	px := got.Body[2].([]any)[0].([]any)
	if px[0] != int32(2) || len(px[2].([]any)) != 8 {
		t.Fatalf("pixmap: %#v", px)
	}
}

func TestSplitSig(t *testing.T) {
	for in, want := range map[string][2]string{"a{sv}s": {"a{sv}", "s"}, "(ia{sv}av)u": {"(ia{sv}av)", "u"}, "aai": {"aai", ""}} {
		a, b, err := splitSig(in)
		if err != nil || a != want[0] || b != want[1] {
			t.Errorf("%s: %q %q %v", in, a, b, err)
		}
	}
}
