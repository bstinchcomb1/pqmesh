// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package sso

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// XML Signature verification for SAML, restricted to what SAML IdPs
// (Shibboleth, ADFS, Entra ID, Keycloak, Okta...) actually send: one
// enveloped signature over the element that carries it, exclusive
// canonicalization, SHA-2 digests, RSA (PKCS#1 v1.5 or PSS) or ECDSA. The
// digest and the signature are computed by the OpenSSL FIPS provider.

const (
	nsDSig    = "http://www.w3.org/2000/09/xmldsig#"
	algExcC14 = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algEnvSig = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
)

var sigAlgs = map[string]struct {
	sig ossl.SigAlg
	ec  bool
}{
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":      {ossl.SigAlg{Digest: "sha256"}, false},
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":      {ossl.SigAlg{Digest: "sha384"}, false},
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":      {ossl.SigAlg{Digest: "sha512"}, false},
	"http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": {ossl.SigAlg{Digest: "sha256", PSS: true}, false},
	"http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1": {ossl.SigAlg{Digest: "sha384", PSS: true}, false},
	"http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1": {ossl.SigAlg{Digest: "sha512", PSS: true}, false},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256":    {ossl.SigAlg{Digest: "sha256"}, true},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384":    {ossl.SigAlg{Digest: "sha384"}, true},
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512":    {ossl.SigAlg{Digest: "sha512"}, true},
}

var digestAlgs = map[string]string{
	"http://www.w3.org/2001/04/xmlenc#sha256":       "sha256",
	"http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
	"http://www.w3.org/2001/04/xmlenc#sha512":       "sha512",
}

// verifyEnveloped checks the ds:Signature that is a direct child of elem and
// signs elem itself (Reference URI = "#" + elem's ID). It returns an error
// unless the signature is valid under one of the trusted public keys.
func verifyEnveloped(t ossl.Tool, elem *node, trusted [][]byte) error {
	sigs := elem.childrenNamed(nsDSig, "Signature")
	if len(sigs) != 1 {
		return fmt.Errorf("%s: want exactly one signature, found %d", describe(elem), len(sigs))
	}
	sig := sigs[0]
	si := sig.child(nsDSig, "SignedInfo")
	if si == nil {
		return errors.New("signature has no SignedInfo")
	}
	cm := si.child(nsDSig, "CanonicalizationMethod")
	if cm == nil || cm.attr("Algorithm") != algExcC14 {
		return errors.New("signature canonicalization must be exclusive c14n")
	}
	sm := si.child(nsDSig, "SignatureMethod")
	if sm == nil {
		return errors.New("signature has no SignatureMethod")
	}
	alg, ok := sigAlgs[sm.attr("Algorithm")]
	if !ok {
		return fmt.Errorf("signature algorithm %q not accepted (SHA-1 and others are refused)", sm.attr("Algorithm"))
	}
	refs := si.childrenNamed(nsDSig, "Reference")
	if len(refs) != 1 {
		return fmt.Errorf("signature must have exactly one Reference, has %d", len(refs))
	}
	ref := refs[0]
	id := elem.attr("ID")
	if id == "" || ref.attr("URI") != "#"+id {
		return fmt.Errorf("signature reference %q does not point at the signed element (ID %q)", ref.attr("URI"), id)
	}
	// only the transforms SAML uses
	var incl []string
	if tr := ref.child(nsDSig, "Transforms"); tr != nil {
		for _, x := range tr.children {
			if !x.elem {
				continue
			}
			if !x.is(nsDSig, "Transform") {
				return errors.New("unexpected element in Transforms")
			}
			switch x.attr("Algorithm") {
			case algEnvSig:
			case algExcC14:
				incl = inclusivePrefixes(x)
			default:
				return fmt.Errorf("signature transform %q not accepted", x.attr("Algorithm"))
			}
		}
	}
	dm := ref.child(nsDSig, "DigestMethod")
	dv := ref.child(nsDSig, "DigestValue")
	if dm == nil || dv == nil {
		return errors.New("reference has no digest")
	}
	dalg, ok := digestAlgs[dm.attr("Algorithm")]
	if !ok {
		return fmt.Errorf("digest algorithm %q not accepted", dm.attr("Algorithm"))
	}
	want, err := base64.StdEncoding.DecodeString(stripSpace(dv.textContent()))
	if err != nil {
		return errors.New("bad DigestValue")
	}
	got, err := t.Digest(dalg, canonicalize(elem, sig, incl))
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("digest mismatch: the signed content was changed")
	}
	sv := sig.child(nsDSig, "SignatureValue")
	if sv == nil {
		return errors.New("signature has no SignatureValue")
	}
	raw, err := base64.StdEncoding.DecodeString(stripSpace(sv.textContent()))
	if err != nil {
		return errors.New("bad SignatureValue")
	}
	if alg.ec {
		if raw, err = rawECDSAToDER(raw); err != nil {
			return err
		}
	}
	signed := canonicalize(si, nil, inclusivePrefixes(cm))
	for _, k := range trusted {
		if t.Verify(k, alg.sig, signed, raw) == nil {
			return nil
		}
	}
	return errors.New("signature does not verify with the IdP's signing certificate(s)")
}

func inclusivePrefixes(n *node) []string {
	for _, c := range n.children {
		if c.elem && c.local == "InclusiveNamespaces" && c.ns() == algExcC14 {
			return strings.Fields(c.attr("PrefixList"))
		}
	}
	return nil
}

func stripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, s)
}

// rawECDSAToDER converts the XML-DSig/JWS r||s encoding to DER.
func rawECDSAToDER(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 || len(raw) > 132 {
		return nil, errors.New("bad ECDSA signature length")
	}
	h := len(raw) / 2
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:h]), new(big.Int).SetBytes(raw[h:])})
}
