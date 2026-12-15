// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"os"
	"strings"
	"testing"
)

func TestRevocationAndCRL(t *testing.T) {
	s, tl := initState(t)
	if s.CRLPEM() == "" || s.CRLNumber != 1 {
		t.Fatalf("init must issue an empty CRL (number %d)", s.CRLNumber)
	}
	for _, n := range []string{"a", "b"} {
		if _, err := s.Sign(csr(t, tl, n), n, nil, nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	first, _, _ := certInfo(s.Nodes["b"].CertPEM)
	if err := s.Renew("b"); err != nil {
		t.Fatal(err)
	}
	second, _, _ := certInfo(s.Nodes["b"].CertPEM)
	if first == second {
		t.Fatal("renewal kept the serial")
	}
	// the current certificate of an enrolled device can't be revoked on its own
	cur, _, _ := certInfo(s.Nodes["a"].CertPEM)
	if _, err := s.RevokeSerial(cur, "keyCompromise"); err == nil || !strings.Contains(err.Error(), "remove") {
		t.Fatalf("revoking a current certificate: %v", err)
	}
	if _, err := s.RevokeSerial("DEADBEEF", ""); err == nil {
		t.Fatal("revoked a serial this CA never issued")
	}
	if _, err := s.RevokeSerial(first, "bogus"); err == nil {
		t.Fatal("accepted an unknown reason")
	}
	// an older certificate of b: revocable by serial
	if name, err := s.RevokeSerial(strings.ToLower(first), "superseded"); err != nil || name != "b" {
		t.Fatalf("revoke old serial: %q %v", name, err)
	}
	if _, err := s.RevokeSerial(first, ""); err == nil {
		t.Fatal("revoked twice")
	}
	// removing b revokes its current certificate too
	if err := s.Remove("b"); err != nil {
		t.Fatal(err)
	}
	if len(s.Revoked) != 2 {
		t.Fatalf("revoked: %+v", s.Revoked)
	}
	crl := s.CRLPEM()
	f := t.TempDir() + "/crl.pem"
	if err := os.WriteFile(f, []byte(crl), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := tl.Run("crl", "-in", f, "-CAfile", s.path("ca.pem"), "-noout", "-text", "-verify")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Signature Algorithm: ML-DSA-87", first, second, "Cessation Of Operation", "Superseded"} {
		if !strings.Contains(strings.ReplaceAll(out, ":", ""), strings.ReplaceAll(want, ":", "")) {
			t.Errorf("CRL lacks %q:\n%s", want, out)
		}
	}
	// every netmap carries it
	m, err := s.NetMapFor("a")
	if err != nil || m.CRLPEM != crl {
		t.Fatalf("netmap CRL: %v", err)
	}
	// re-enrolling the same name gets a fresh, unrevoked certificate
	if _, err := s.Sign(csr(t, tl, "b"), "b", nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := certInfo(s.Nodes["b"].CertPEM); s.isRevoked(again) {
		t.Fatal("new certificate is on the CRL")
	}
	n := s.CRLNumber
	if err := s.RefreshCRL(); err != nil || s.CRLNumber != n+1 || s.CRLDue() {
		t.Fatalf("refresh: %v %d", err, s.CRLNumber)
	}
}

func TestNormSerial(t *testing.T) {
	for in, want := range map[string]string{"0x00ab:CD": "ABCD", "7f": "7F", "00": "0"} {
		if got, err := NormSerial(in); err != nil || got != want {
			t.Errorf("%q -> %q %v", in, got, err)
		}
	}
	if _, err := NormSerial("xyz"); err == nil {
		t.Error("non-hex accepted")
	}
}
