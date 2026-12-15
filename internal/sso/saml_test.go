// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package sso

// The tests play the identity provider with Go's crypto (test code only:
// pqmesh itself verifies everything in the OpenSSL FIPS provider).

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

func tool(t *testing.T) ossl.Tool {
	t.Helper()
	tl := ossl.Default()
	if _, err := os.Stat(tl.Bin); err != nil {
		t.Skip("OpenSSL FIPS build not installed; run third_party/build-openssl.sh")
	}
	return tl
}

type idpKey struct {
	signer  crypto.Signer
	certDER []byte
}

func newRSAKey(t *testing.T, bits int) idpKey {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return selfSign(t, k)
}

func newECKey(t *testing.T) idpKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return selfSign(t, k)
}

func selfSign(t *testing.T, k crypto.Signer) idpKey {
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp.example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return idpKey{k, der}
}

const (
	idpEntity = "https://idp.example.org/idp/shibboleth"
	idpSSO    = "https://idp.example.org/idp/profile/SAML2/Redirect/SSO"
	publicURL = "http://100.96.0.1:8080"
)

func idpMetadata(keys ...idpKey) string {
	var kd strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&kd, `<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
%s
</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, base64.StdEncoding.EncodeToString(k.certDER))
	}
	return fmt.Sprintf(`<?xml version="1.0"?>
<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
<md:EntityDescriptor entityID="%s">
 <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  %s
  <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>bm90IGEgY2VydA==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.org/idp/profile/SAML2/POST/SSO"/>
  <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>
 </md:IDPSSODescriptor>
</md:EntityDescriptor>
</md:EntitiesDescriptor>`, idpEntity, kd.String(), idpSSO)
}

func samlProvider(t *testing.T, keys ...idpKey) *Provider {
	t.Helper()
	p, err := New(Config{Mode: "saml", PublicURL: publicURL, SAML: &SAML{IdPMetadata: idpMetadata(keys...)},
		GroupMap: map[string]string{"cn=netops,ou=groups,dc=example,dc=org": "group:admins"}}, tool(t))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// resp holds the knobs of a test SAML response.
type resp struct {
	inResponseTo, destination, issuer, assertIssuer, audience, recipient, status string
	notOnOrAfter, notBefore                                                      time.Time
	eppn                                                                         string
	groups                                                                       []string
	assertionID                                                                  string
}

func defaultResp(reqID string) resp {
	now := time.Now().UTC()
	return resp{inResponseTo: reqID, destination: publicURL + PathACS, issuer: idpEntity, assertIssuer: idpEntity,
		audience: publicURL + PathMetadata, recipient: publicURL + PathACS, status: statusOK,
		notOnOrAfter: now.Add(5 * time.Minute), notBefore: now.Add(-time.Minute), eppn: "Alice@example.org",
		groups: []string{"cn=netops,ou=groups,dc=example,dc=org", "cn=staff,ou=groups,dc=example,dc=org"}, assertionID: "_a" + fmt.Sprint(time.Now().UnixNano())}
}

func (r resp) assertion() string {
	ts := func(t time.Time) string { return t.Format(time.RFC3339) }
	var gv strings.Builder
	for _, g := range r.groups {
		fmt.Fprintf(&gv, `<saml2:AttributeValue>%s</saml2:AttributeValue>`, g)
	}
	return fmt.Sprintf(`<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsd="http://www.w3.org/2001/XMLSchema" ID="%s" IssueInstant="%s" Version="2.0">
<saml2:Issuer>%s</saml2:Issuer><!--SIG-->
<saml2:Subject>
 <saml2:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient">AAdzZWNyZXQx</saml2:NameID>
 <saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
  <saml2:SubjectConfirmationData Address="100.96.0.5" InResponseTo="%s" NotOnOrAfter="%s" Recipient="%s"/>
 </saml2:SubjectConfirmation>
</saml2:Subject>
<saml2:Conditions NotBefore="%s" NotOnOrAfter="%s">
 <saml2:AudienceRestriction><saml2:Audience>%s</saml2:Audience></saml2:AudienceRestriction>
</saml2:Conditions>
<saml2:AuthnStatement AuthnInstant="%s" SessionIndex="_s1"><saml2:AuthnContext><saml2:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml2:AuthnContextClassRef></saml2:AuthnContext></saml2:AuthnStatement>
<saml2:AttributeStatement>
 <saml2:Attribute FriendlyName="eduPersonPrincipalName" Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.6" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml2:AttributeValue xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xsd:string">%s</saml2:AttributeValue></saml2:Attribute>
 <saml2:Attribute FriendlyName="mail" Name="urn:oid:0.9.2342.19200300.100.1.3" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml2:AttributeValue>alice@example.org</saml2:AttributeValue></saml2:Attribute>
 <saml2:Attribute FriendlyName="isMemberOf" Name="urn:oid:1.3.6.1.4.1.5923.1.5.1.1" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">%s</saml2:Attribute>
</saml2:AttributeStatement>
</saml2:Assertion>`, r.assertionID, ts(time.Now().UTC()), r.assertIssuer, r.inResponseTo, ts(r.notOnOrAfter), r.recipient,
		ts(r.notBefore), ts(r.notOnOrAfter), r.audience, ts(time.Now().UTC()), r.eppn, gv.String())
}

func (r resp) response(assertion string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" Destination="%s" ID="_r%d" InResponseTo="%s" IssueInstant="%s" Version="2.0">
<saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">%s</saml2:Issuer><!--SIG-->
<saml2p:Status><saml2p:StatusCode Value="%s"/></saml2p:Status>
%s
</saml2p:Response>`, r.destination, time.Now().UnixNano(), r.inResponseTo, time.Now().UTC().Format(time.RFC3339), r.issuer, r.status, assertion)
}

type sigOpts struct {
	method string // SignatureMethod URI
	pss    bool
}

var rsaSHA256 = sigOpts{method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}

// sign fills the <!--SIG--> marker of the element with the given ID with an
// enveloped exc-c14n signature. Comments are not part of the canonical form,
// so the marker does not change the digest.
func sign(t *testing.T, doc string, id string, k idpKey, o sigOpts) string {
	t.Helper()
	root, err := parseXML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	var elem *node
	root.walk(func(n *node) {
		if n.attr("ID") == id {
			elem = n
		}
	})
	if elem == nil {
		t.Fatalf("no element %s", id)
	}
	d := sha256.Sum256(canonicalize(elem, nil, []string{"xsd"}))
	si := fmt.Sprintf(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="%s"/><ds:Reference URI="#%s"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xsd"/></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>%s</ds:DigestValue></ds:Reference></ds:SignedInfo>`,
		o.method, id, base64.StdEncoding.EncodeToString(d[:]))
	sin, err := parseXML([]byte(si))
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(canonicalize(sin, nil, nil))
	var sv []byte
	switch k := k.signer.(type) {
	case *rsa.PrivateKey:
		if o.pss {
			sv, err = rsa.SignPSS(rand.Reader, k, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sv, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
		}
	case *ecdsa.PrivateKey:
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, k, h[:])
		sv = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	if err != nil {
		t.Fatal(err)
	}
	sig := `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` + si + `<ds:SignatureValue>` +
		base64.StdEncoding.EncodeToString(sv) + `</ds:SignatureValue></ds:Signature>`
	// the marker right after this element's Issuer
	start := strings.Index(doc, `ID="`+id+`"`)
	m := strings.Index(doc[start:], "<!--SIG-->")
	if start < 0 || m < 0 {
		t.Fatal("no marker")
	}
	return doc[:start+m] + sig + doc[start+m+len("<!--SIG-->"):]
}

func post(raw string) *http.Request {
	f := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(raw))}}
	r := httptest.NewRequest("POST", PathACS, strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// startLogin runs LoginURL and returns the AuthnRequest ID it sent.
func startLogin(t *testing.T, p *Provider) (reqID, relay string) {
	t.Helper()
	u, err := p.LoginURL("/admin/#users")
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(u)
	if !strings.HasPrefix(u, idpSSO+"?") {
		t.Fatalf("login URL %s", u)
	}
	raw, _ := base64.StdEncoding.DecodeString(pu.Query().Get("SAMLRequest"))
	xmlb, err := inflate(raw)
	if err != nil {
		t.Fatal(err)
	}
	req, err := parseXML(xmlb)
	if err != nil {
		t.Fatal(err)
	}
	ar := req
	if !ar.is(nsSAMLP, "AuthnRequest") || ar.attr("AssertionConsumerServiceURL") != publicURL+PathACS || ar.attr("Destination") != idpSSO {
		t.Fatalf("AuthnRequest: %s", xmlb)
	}
	return ar.attr("ID"), pu.Query().Get("RelayState")
}

func TestSAMLShibbolethDefaults(t *testing.T) {
	k := newRSAKey(t, 3072)
	p := samlProvider(t, k)
	// Shibboleth IdP's default for SAML 2 SSO: signed Response, unsigned assertion
	id, relay := startLogin(t, p)
	r := defaultResp(id)
	raw := r.response(r.assertion())
	raw = sign(t, raw, responseID(raw), k, rsaSHA256)
	f := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(raw))}, "RelayState": {relay}}
	req := httptest.NewRequest("POST", PathACS, strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	got, ret, err := p.Callback(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.User != "alice@example.org" || got.Email != "alice@example.org" || ret != "/admin/#users" || len(got.Groups) != 2 {
		t.Fatalf("identity %+v return %q", got, ret)
	}
	if g := p.MapGroups(got.Groups); len(g) != 1 || g[0] != "group:admins" {
		t.Fatalf("mapped groups %v", g)
	}
	// the same POST again: the login was used up
	req = httptest.NewRequest("POST", PathACS, strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, _, err := p.Callback(req); err == nil {
		t.Fatal("replayed response accepted")
	}
}

func responseID(raw string) string {
	i := strings.Index(raw, `ID="_r`) + 4
	return raw[i : i+strings.Index(raw[i:], `"`)]
}

func TestSAMLSignatureVariants(t *testing.T) {
	rk, ek := newRSAKey(t, 2048), newECKey(t)
	p := samlProvider(t, rk, ek)
	cases := map[string]func(r resp) string{
		"assertion signed (rsa-sha256)": func(r resp) string {
			return r.response(sign(t, r.assertion(), r.assertionID, rk, rsaSHA256))
		},
		"both signed": func(r resp) string {
			raw := r.response(sign(t, r.assertion(), r.assertionID, rk, rsaSHA256))
			return sign(t, raw, responseID(raw), rk, rsaSHA256)
		},
		"ecdsa-sha256 (second metadata key)": func(r resp) string {
			raw := r.response(r.assertion())
			return sign(t, raw, responseID(raw), ek, sigOpts{method: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"})
		},
		"rsa-pss sha256": func(r resp) string {
			raw := r.response(r.assertion())
			return sign(t, raw, responseID(raw), rk, sigOpts{method: "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1", pss: true})
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			id, _ := startLogin(t, p)
			if got, _, err := p.Callback(post(mk(defaultResp(id)))); err != nil || got.User != "alice@example.org" {
				t.Fatalf("%v %+v", err, got)
			}
		})
	}
}

func TestSAMLRejects(t *testing.T) {
	k, other := newRSAKey(t, 2048), newRSAKey(t, 2048)
	p := samlProvider(t, k)
	signResp := func(raw string) string { return sign(t, raw, responseID(raw), k, rsaSHA256) }
	cases := []struct {
		name string
		mk   func(r resp) string
		want string
	}{
		{"unsigned", func(r resp) string { return r.response(r.assertion()) }, "both unsigned"},
		{"tampered after signing", func(r resp) string {
			return strings.Replace(signResp(r.response(r.assertion())), "Alice@example.org", "mallory@example.org", 1)
		}, "digest mismatch"},
		{"signed by another key", func(r resp) string {
			raw := r.response(r.assertion())
			return sign(t, raw, responseID(raw), other, rsaSHA256)
		}, "does not verify"},
		{"sha1 signature", func(r resp) string {
			raw := r.response(r.assertion())
			return sign(t, raw, responseID(raw), k, sigOpts{method: "http://www.w3.org/2000/09/xmldsig#rsa-sha1"})
		}, "not accepted"},
		{"wrong audience", func(r resp) string {
			r.audience = "https://other.example.org/sp"
			return signResp(r.response(r.assertion()))
		}, "another service"},
		{"expired", func(r resp) string {
			r.notOnOrAfter = time.Now().Add(-10 * time.Minute)
			return signResp(r.response(r.assertion()))
		}, "expired"},
		{"not yet valid", func(r resp) string {
			r.notBefore = time.Now().Add(10 * time.Minute)
			return signResp(r.response(r.assertion()))
		}, "not valid yet"},
		{"wrong recipient", func(r resp) string {
			r.recipient = "https://evil.example/acs"
			return signResp(r.response(r.assertion()))
		}, "bearer subject confirmation"},
		{"wrong destination", func(r resp) string {
			r.destination = "https://evil.example/acs"
			return signResp(r.response(r.assertion()))
		}, "is for"},
		{"wrong issuer", func(r resp) string {
			r.issuer, r.assertIssuer = "https://evil.example/idp", "https://evil.example/idp"
			return signResp(r.response(r.assertion()))
		}, "issuer"},
		{"assertion from another issuer", func(r resp) string {
			r.assertIssuer = "https://evil.example/idp"
			return signResp(r.response(r.assertion()))
		}, "assertion issuer"},
		{"status not success", func(r resp) string {
			r.status = "urn:oasis:names:tc:SAML:2.0:status:Requester"
			return signResp(r.response(r.assertion()))
		}, "refused"},
		{"unknown request", func(r resp) string { r.inResponseTo = "_notours"; return signResp(r.response(r.assertion())) }, "no login started here"},
		{"unsolicited", func(r resp) string { r.inResponseTo = ""; return signResp(r.response(r.assertion())) }, "unsolicited"},
		{"encrypted assertion", func(r resp) string {
			return signResp(r.response(`<saml2:EncryptedAssertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml2:EncryptedAssertion>`))
		}, "encrypted"},
		{"two assertions", func(r resp) string {
			a := r.assertion()
			r2 := r
			r2.assertionID += "b"
			return signResp(r.response(a + r2.assertion()))
		}, "exactly one assertion"},
		{"wrapping: forged assertion beside the signed one", func(r resp) string {
			signed := sign(t, r.assertion(), r.assertionID, k, rsaSHA256)
			f := r
			f.assertionID += "f"
			f.eppn = "mallory@example.org"
			return r.response(`<saml2p:Extensions>` + signed + `</saml2p:Extensions>` + f.assertion())
		}, "both unsigned"},
		{"wrapping: signature moved onto a forged assertion", func(r resp) string {
			signed := sign(t, r.assertion(), r.assertionID, k, rsaSHA256)
			s := signed[strings.Index(signed, "<ds:Signature") : strings.Index(signed, "</ds:Signature>")+len("</ds:Signature>")]
			f := r
			f.assertionID += "f"
			f.eppn = "mallory@example.org"
			return r.response(strings.Replace(f.assertion(), "<!--SIG-->", s, 1))
		}, "does not point at the signed element"},
		{"wrapping: duplicate IDs", func(r resp) string {
			signed := sign(t, r.assertion(), r.assertionID, k, rsaSHA256)
			f := r
			f.eppn = "mallory@example.org"
			return r.response(`<saml2p:Extensions>` + signed + `</saml2p:Extensions>` + strings.Replace(f.assertion(), "<!--SIG-->", signed[strings.Index(signed, "<ds:Signature"):strings.Index(signed, "</ds:Signature>")+15], 1))
		}, "repeats ID"},
		{"doctype", func(r resp) string {
			return `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>` + strings.TrimPrefix(signResp(r.response(r.assertion())), `<?xml version="1.0" encoding="UTF-8"?>`)
		}, "DOCTYPE"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id, _ := startLogin(t, p)
			r := defaultResp(id)
			_, _, err := p.Callback(post(c.mk(r)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
	// assertion replay: a valid assertion accepted once, refused the second time
	id, _ := startLogin(t, p)
	r := defaultResp(id)
	raw := signResp(r.response(r.assertion()))
	if _, _, err := p.Callback(post(raw)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.validateResponse([]byte(raw)); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replay: %v", err)
	}
}

// The comment-splitting trick (CVE-2017-11427 family): a comment inside the
// user name must not truncate it.
func TestSAMLCommentInUserName(t *testing.T) {
	k := newRSAKey(t, 2048)
	p := samlProvider(t, k)
	id, _ := startLogin(t, p)
	r := defaultResp(id)
	r.eppn = "alice@example.org<!---->.evil.example"
	raw := r.response(r.assertion())
	got, _, err := p.Callback(post(sign(t, raw, responseID(raw), k, rsaSHA256)))
	if err != nil || got.User != "alice@example.org.evil.example" {
		t.Fatalf("%v %q", err, got.User)
	}
}

// canonicalize must agree with libxml2's exclusive c14n (xmllint).
func TestCanonicalizeMatchesLibxml2(t *testing.T) {
	if _, err := exec.LookPath("xmllint"); err != nil {
		t.Skip("xmllint not installed")
	}
	r := defaultResp("_x")
	for _, doc := range []string{
		strings.ReplaceAll(r.response(r.assertion()), "<!--SIG-->", ""),
		`<a:root xmlns:a="urn:a" xmlns:b="urn:b" xmlns="urn:d" z="1" b:y="2" a:x="3"><child attr="&lt;&amp;&quot;"><b:x xmlns:c="urn:c">t&gt;ext&#xD;<![CDATA[<cd>]]></b:x><plain xmlns=""/></child></a:root>`,
	} {
		f := t.TempDir() + "/d.xml"
		if err := os.WriteFile(f, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		want, err := exec.Command("xmllint", "--exc-c14n", f).Output()
		if err != nil {
			t.Fatal(err)
		}
		root, err := parseXML([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if got := canonicalize(root, nil, nil); !bytes.Equal(got, bytes.TrimRight(want, "\n")) {
			t.Fatalf("c14n differs\n got: %s\nwant: %s", got, want)
		}
	}
}

func TestSPMetadataAndConfig(t *testing.T) {
	p := samlProvider(t, newRSAKey(t, 2048))
	md := string(p.SPMetadata())
	for _, want := range []string{`entityID="` + publicURL + PathMetadata + `"`, `WantAssertionsSigned="true"`, `Location="` + publicURL + PathACS + `"`} {
		if !strings.Contains(md, want) {
			t.Fatalf("SP metadata lacks %s:\n%s", want, md)
		}
	}
	if _, err := parseXML([]byte(md)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.IdPSummary(), "1 signing key") {
		t.Fatalf("summary %s (the encryption key must be ignored)", p.IdPSummary())
	}
	bad := []Config{
		{Mode: "saml", PublicURL: "ftp://x", SAML: &SAML{IdPMetadata: "<x/>"}},
		{Mode: "saml", PublicURL: publicURL},
		{Mode: "oidc", PublicURL: publicURL, OIDC: &OIDC{Issuer: "https://x"}},
		{Mode: "saml", PublicURL: publicURL, SAML: &SAML{IdPMetadata: "<x/>"}, GroupMap: map[string]string{"a": "admins"}},
	}
	for i, c := range bad {
		if c.Validate() == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
	c := Config{GroupMap: map[string]string{"cn=x": "group:x"}, GroupPrefix: "pqmesh-"}
	if g := c.MapGroups([]string{"cn=x", "pqmesh-Net Ops", "pqmesh-", "other"}); strings.Join(g, ",") != "group:net-ops,group:x" {
		t.Fatalf("MapGroups %v", g)
	}
	for in, want := range map[string]string{"/admin/#rules": "/admin/#rules", "//evil.example/admin/": "/admin/", "https://evil.example": "/admin/", "/admin/\r\nX: y": "/admin/"} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q", in, got)
		}
	}
}

func TestSessions(t *testing.T) {
	p := samlProvider(t, newRSAKey(t, 2048))
	c, err := p.NewSession("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !c.HttpOnly || c.Path != "/admin" || c.SameSite != http.SameSiteLaxMode || len(c.Value) != 64 {
		t.Fatalf("cookie %+v", c)
	}
	r := httptest.NewRequest("GET", "/admin/", nil)
	r.AddCookie(c)
	if s, ok := p.Session(r); !ok || s.User != "alice" {
		t.Fatal("session not found")
	}
	p.now = func() time.Time { return time.Now().Add(9 * time.Hour) }
	if _, ok := p.Session(r); ok {
		t.Fatal("session outlived its 8 hours")
	}
	p.now = time.Now
	r2 := httptest.NewRequest("GET", "/admin/", nil)
	r2.AddCookie(&http.Cookie{Name: CookieName, Value: strings.Repeat("0", 64)})
	if _, ok := p.Session(r2); ok {
		t.Fatal("made-up session accepted")
	}
	c2, _ := p.NewSession("bob")
	r3 := httptest.NewRequest("POST", PathLogout, nil)
	r3.AddCookie(c2)
	if out := p.Logout(r3); out.MaxAge >= 0 {
		t.Fatalf("logout cookie %+v", out)
	}
	if _, ok := p.Session(r3); ok {
		t.Fatal("session survived logout")
	}
}

func inflate(b []byte) ([]byte, error) { return io.ReadAll(flate.NewReader(bytes.NewReader(b))) }
