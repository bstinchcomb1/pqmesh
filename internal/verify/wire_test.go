// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package verify

import (
	"testing"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/ikepcap"
)

func tr(typ, id uint16, kl int) ikepcap.Transform {
	return ikepcap.Transform{Type: typ, ID: id, KeyLen: kl}
}

func TestCNSAProposal(t *testing.T) {
	good := ikepcap.Proposal{Transforms: []ikepcap.Transform{
		tr(cnsa2.TransformENCR, cnsa2.EncrAESGCM16, 256), tr(cnsa2.TransformPRF, cnsa2.PRFSHA2_384, 0),
		tr(cnsa2.TransformKE, cnsa2.KEECP384, 0), tr(cnsa2.TransformADDKE1, cnsa2.KEMLKEM1024, 0)}}
	if p := cnsaProposalProblems(good); len(p) != 0 {
		t.Fatalf("good proposal flagged: %v", p)
	}
	cases := map[string]ikepcap.Proposal{
		"aes128":    {Transforms: append([]ikepcap.Transform{tr(1, 20, 128)}, good.Transforms[1:]...)},
		"mlkem768":  {Transforms: append(append([]ikepcap.Transform{}, good.Transforms[:3]...), tr(6, cnsa2.KEMLKEM768, 0))},
		"no-addke":  {Transforms: good.Transforms[:3]},
		"x25519":    {Transforms: []ikepcap.Transform{good.Transforms[0], good.Transforms[1], tr(4, 31, 0), good.Transforms[3]}},
		"sha256":    {Transforms: []ikepcap.Transform{good.Transforms[0], tr(2, 5, 0), good.Transforms[2], good.Transforms[3]}},
		"extra-ke2": {Transforms: append(append([]ikepcap.Transform{}, good.Transforms...), tr(7, cnsa2.KEMLKEM1024, 0))},
	}
	for name, p := range cases {
		if len(cnsaProposalProblems(p)) == 0 {
			t.Errorf("%s: not flagged", name)
		}
	}
}

func TestVersionAtLeast(t *testing.T) {
	for _, c := range []struct {
		have string
		ok   bool
	}{{"6.2.0", true}, {"6.2.1", true}, {"6.10.0", true}, {"6.1.9", false}, {"5.9.14", false}, {"6.2.0dr1", true}} {
		if versionAtLeast(c.have, "6.2.0") != c.ok {
			t.Errorf("%s", c.have)
		}
	}
}
