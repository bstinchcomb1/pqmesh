// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

func TestCARollover(t *testing.T) {
	s, tl := initState(t)
	if _, err := s.Sign(csr(t, tl, "a"), "a", nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	oldCA := mustRead(t, s.path("ca.pem"))
	oldA := s.Nodes["a"].CertPEM
	if err := s.RolloverReissue(); err == nil {
		t.Fatal("reissue before start")
	}
	if err := s.RolloverStart(); err != nil {
		t.Fatal(err)
	}
	if err := s.RolloverStart(); err == nil {
		t.Fatal("second start accepted")
	}
	m, err := s.NetMapFor("a")
	if err != nil || m.CAPEM != oldCA || m.NextCAPEM == "" || m.NextCAPEM == oldCA || m.NextCRLPEM == "" {
		t.Fatalf("netmap during rollover: %v", err)
	}
	newCA := m.NextCAPEM
	// nobody has reported yet
	for _, p := range s.RolloverProgress() {
		if p.Name == "a" && (p.TrustsNew || p.NewCert) {
			t.Fatalf("progress before any poll: %+v", p)
		}
	}
	if err := s.RecordSeen("a", SeenEntry{CA: netmap.PEMHash(oldCA), Next: netmap.PEMHash(newCA), Cert: netmap.PEMHash(oldA), At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.RolloverReissue(); err != nil {
		t.Fatal(err)
	}
	newA := s.Nodes["a"].CertPEM
	if newA == oldA || netmap.SameKey(oldA, newA) != nil {
		t.Fatal("re-issued certificate must be new but for the same key")
	}
	if out, err := tl.Run("verify", "-CAfile", s.path(nextCA), s.path("issued/a.pem")); err != nil || !strings.Contains(out, "OK") {
		t.Fatalf("re-issued certificate does not chain to the new CA: %v %s", err, out)
	}
	// a enrolled during the rollover gets a new-CA certificate too
	if _, err := s.Sign(csr(t, tl, "b"), "b", nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := tl.Run("verify", "-CAfile", s.path(nextCA), s.path("issued/b.pem")); err != nil {
		t.Fatal("device enrolled after reissue not under the new CA")
	}
	// a has not picked up its new certificate: finish refuses
	if _, err := s.RolloverFinish(false); err == nil || !strings.Contains(err.Error(), "a") {
		t.Fatalf("finish with a behind: %v", err)
	}
	for _, n := range []string{"a", "b"} {
		_ = s.RecordSeen(n, SeenEntry{CA: netmap.PEMHash(oldCA), Next: netmap.PEMHash(newCA), Cert: netmap.PEMHash(s.Nodes[n].CertPEM), At: time.Now()})
	}
	if behind, err := s.RolloverFinish(false); err != nil || len(behind) != 0 {
		t.Fatalf("finish: %v %v", behind, err)
	}
	if mustRead(t, s.path("ca.pem")) != newCA || s.Rollover != nil {
		t.Fatal("new CA not in place")
	}
	if _, err := os.Stat(s.path(nextKey)); !os.IsNotExist(err) {
		t.Fatal("next CA key left behind")
	}
	m, _ = s.NetMapFor("a")
	if m.CAPEM != newCA || m.NextCAPEM != "" {
		t.Fatal("netmap after finish")
	}
	// signing and CRLs work with the new CA
	if err := s.Remove("b"); err != nil {
		t.Fatal(err)
	}
	f := t.TempDir() + "/crl.pem"
	_ = os.WriteFile(f, []byte(s.CRLPEM()), 0o600)
	if _, err := tl.Run("crl", "-in", f, "-CAfile", s.path("ca.pem"), "-noout", "-verify"); err != nil {
		t.Fatalf("CRL after rollover: %v", err)
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
