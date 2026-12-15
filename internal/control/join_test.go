// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/join"
)

// A device enrols itself with a join token: it gets the key's device group,
// only the control node as a first peer, and a certificate for its own key
// that chains to the CA named in the token. A used single-use key, a token
// whose CA fingerprint was tampered with, a forged join key and a revoked key
// are all refused.
func TestJoinToken(t *testing.T) {
	s, tl := initState(t)
	srv := httptest.NewServer(join.Handler(tl, joinEnroller{&Server{Dir: s.dir, Tool: tl}}, t.Logf))
	defer srv.Close()
	ep := strings.TrimPrefix(srv.URL, "http://")
	ctx := context.Background()

	tok, k, err := s.CreateAuthKey(AuthKeyOptions{Tags: []string{"tag:opengear"}, TTL: time.Hour, Endpoint: ep})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(k.PubPEM, "PRIVATE") {
		t.Fatal("the state must keep only the join key's public half")
	}
	tok2, err := join.Parse(tok.String())
	if err != nil || tok2.Endpoint != ep || tok2.IDHex() != k.ID {
		t.Fatalf("token round trip: %+v %v", tok2, err)
	}
	dir := t.TempDir()
	m, err := join.Join(ctx, tl, tok2, "site7", dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Self.Tags) != 1 || m.Self.Tags[0] != "tag:opengear" || len(m.Peers) != 1 || m.Peers[0].OverlayIP != m.ControlOverlayIP {
		t.Fatalf("first netmap: tags %v peers %d", m.Self.Tags, len(m.Peers))
	}
	for _, f := range []string{"node.key", "netmap.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := join.Join(ctx, tl, tok2, "site8", t.TempDir()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("single-use key used twice: %v", err)
	}

	re, _, err := s.CreateAuthKey(AuthKeyOptions{Reusable: true, TTL: time.Hour, Endpoint: ep})
	if err != nil {
		t.Fatal(err)
	}
	bad := re
	bad.CAHash = append([]byte{}, re.CAHash...)
	bad.CAHash[0] ^= 1
	if _, err := join.Join(ctx, tl, bad, "site9", t.TempDir()); err == nil || !strings.Contains(err.Error(), "not the one in the token") {
		t.Fatalf("tampered CA fingerprint: %v", err)
	}
	forged := re
	forged.Seed = make([]byte, 32) // the right key ID, the wrong key
	if _, err := join.Join(ctx, tl, forged, "site10", t.TempDir()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("forged join key: %v", err)
	}
	if err := s.RevokeAuthKey(re.IDHex()); err != nil {
		t.Fatal(err)
	}
	if _, err := join.Join(ctx, tl, re, "site11", t.TempDir()); err == nil {
		t.Fatal("revoked key enrolled a device")
	}
	st, err := Open(s.dir, tl)
	if err != nil {
		t.Fatal(err)
	}
	// site9 was enrolled by the genuine control node and then refused by the
	// device (the CA did not match its token): the certificate is for a key
	// only that device holds. The forged and revoked attempts enrolled nothing.
	if st.Nodes["site7"] == nil || st.Nodes["site10"] != nil || st.Nodes["site11"] != nil || st.authKey(k.ID).Uses != 1 {
		t.Fatalf("state after joins: site7=%v site10=%v site11=%v uses=%d", st.Nodes["site7"] != nil, st.Nodes["site10"] != nil, st.Nodes["site11"] != nil, st.authKey(k.ID).Uses)
	}
}
