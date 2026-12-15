// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package sso

import (
	"bytes"
	"testing"
)

// The XML parser and canonicaliser see attacker-controlled bytes (a SAML
// response posted by any browser in the mesh). They must never panic, and
// canonical output must be stable: canonicalising it again gives the same.
func FuzzParseCanonicalize(f *testing.F) {
	r := defaultResp("_x")
	for _, seed := range []string{
		r.response(r.assertion()),
		`<a xmlns="urn:a" xmlns:b="urn:b"><b:c b:d="1">t&amp;x<![CDATA[<y>]]></b:c><!-- c --></a>`,
		`<a:root xmlns:a="urn:a"><child xmlns=""/></a:root>`,
		`<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "x">]><x>&e;</x>`,
		`<x xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature/></x>`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		root, err := parseXML(b)
		if err != nil {
			return
		}
		c1 := canonicalize(root, nil, []string{"xsd", "#default"})
		root2, err := parseXML(c1)
		if err != nil {
			t.Fatalf("canonical form does not parse: %v\n%s", err, c1)
		}
		if c2 := canonicalize(root2, nil, []string{"xsd", "#default"}); !bytes.Equal(c1, c2) {
			t.Fatalf("canonical form not stable:\n%s\n%s", c1, c2)
		}
	})
}

// validateResponse on arbitrary input: errors, never panics. Seeds are a
// valid signed response and pieces of one; the fuzzer mutates them.
func FuzzValidateResponse(f *testing.F) {
	k := newRSAKey(f, 2048)
	p := samlProvider(f, k)
	r := defaultResp("_req")
	raw := r.response(r.assertion())
	signed := sign(f, raw, responseID(raw), k, rsaSHA256)
	f.Add([]byte(signed))
	f.Add([]byte(raw))
	f.Add([]byte(r.assertion()))
	f.Fuzz(func(t *testing.T, b []byte) {
		id, _, err := p.validateResponse(b)
		if err == nil && id.User == "" {
			t.Fatal("accepted a response without a user")
		}
	})
}
