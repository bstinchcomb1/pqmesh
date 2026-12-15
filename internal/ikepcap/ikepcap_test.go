// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package ikepcap

import (
	"net/netip"
	"testing"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
)

// cnsa2.pcap / lab.ikev2_keys were captured from lab/lab.sh (lab-only keys).
func TestCNSA2Capture(t *testing.T) {
	pkts, err := ReadPcap("testdata/cnsa2.pcap")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := LoadKeys("testdata/lab.ikev2_keys")
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(pkts, keys, netip.MustParsePrefix("100.96.0.0/12"))
	if len(r.SAs) == 0 || r.Decrypted == 0 {
		t.Fatalf("expected decrypted IKE SAs, got %d SAs / %d decrypted", len(r.SAs), r.Decrypted)
	}
	for _, sa := range r.SAs {
		var sel *Proposal
		for _, m := range sa.Exchanges(cnsa2.ExchIKESAInit) {
			if m.Response && len(m.Proposals) == 1 {
				sel = &m.Proposals[0]
			}
		}
		if sel == nil {
			continue
		}
		if !sel.Has(cnsa2.TransformADDKE1, cnsa2.KEMLKEM1024) || !sel.Has(cnsa2.TransformKE, cnsa2.KEECP384) {
			t.Errorf("SA %x: selected %v", sa.SPIi, sel.Transforms)
		}
		var mlkem, auth int
		for _, m := range sa.Exchanges(cnsa2.ExchIKEIntermediate) {
			for _, k := range m.KEs {
				if k.Group == cnsa2.KEMLKEM1024 && k.DataLen == 1568 {
					mlkem++
				}
			}
		}
		for _, m := range sa.Exchanges(cnsa2.ExchIKEAuth) {
			for _, a := range m.Auths {
				if a.Method == 14 && a.SigOID == cnsa2.OIDMLDSA87 {
					auth++
				}
			}
		}
		if mlkem != 2 || auth != 2 {
			t.Errorf("SA %x: ML-KEM-1024 KE payloads %d (want 2), ML-DSA-87 AUTH %d (want 2)", sa.SPIi, mlkem, auth)
		}
	}
	if len(r.Plaintext) != 0 || r.IPFragments != 0 {
		t.Errorf("plaintext=%v fragments=%d", r.Plaintext, r.IPFragments)
	}
}

func TestDowngradeCaptureHasNoIntermediate(t *testing.T) {
	pkts, err := ReadPcap("testdata/downgrade.pcap")
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(pkts, nil, netip.Prefix{})
	found := false
	for _, sa := range r.SAs {
		for _, m := range sa.Exchanges(cnsa2.ExchIKESAInit) {
			if m.Response && len(m.Proposals) == 1 && m.Proposals[0].Has(cnsa2.TransformKE, 19) {
				found = true
				if len(sa.Exchanges(cnsa2.ExchIKEIntermediate)) != 0 {
					t.Error("downgraded SA unexpectedly has IKE_INTERMEDIATE")
				}
			}
		}
	}
	if !found {
		t.Fatal("expected a P-256-only SA in the downgrade capture")
	}
}
