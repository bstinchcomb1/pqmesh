// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package sso

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

const (
	nsMD         = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsSAML       = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsSAMLP      = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsEnc        = "http://www.w3.org/2001/04/xmlenc#"
	bindRedir    = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	bindPOST     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	statusOK     = "urn:oasis:names:tc:SAML:2.0:status:Success"
	cmBearer     = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	nidTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	clockSkew    = 3 * time.Minute
)

type samlIdP struct {
	entityID string
	ssoURL   string   // HTTP-Redirect SingleSignOnService
	keys     [][]byte // signing public keys (PEM), from the metadata certificates
	subjects []string
}

// parseIdPMetadata reads an EntityDescriptor (or an EntitiesDescriptor and
// picks entityID) and its signing certificates.
func parseIdPMetadata(t ossl.Tool, b []byte, entityID string) (*samlIdP, error) {
	root, err := parseXML(b)
	if err != nil {
		return nil, fmt.Errorf("IdP metadata: %w", err)
	}
	var eds []*node
	root.walk(func(n *node) {
		if n.is(nsMD, "EntityDescriptor") && len(n.childrenNamed(nsMD, "IDPSSODescriptor")) > 0 {
			eds = append(eds, n)
		}
	})
	var ed *node
	for _, e := range eds {
		if entityID == "" || e.attr("entityID") == entityID {
			if ed != nil {
				return nil, errors.New("IdP metadata holds several identity providers: set the IdP entity ID")
			}
			ed = e
		}
	}
	if ed == nil {
		return nil, errors.New("IdP metadata: no matching IDPSSODescriptor")
	}
	idp := &samlIdP{entityID: ed.attr("entityID")}
	d := ed.childrenNamed(nsMD, "IDPSSODescriptor")[0]
	for _, s := range d.childrenNamed(nsMD, "SingleSignOnService") {
		if s.attr("Binding") == bindRedir {
			idp.ssoURL = s.attr("Location")
			break
		}
	}
	if idp.ssoURL == "" {
		return nil, errors.New("IdP metadata: no HTTP-Redirect SingleSignOnService")
	}
	if u, err := url.Parse(idp.ssoURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("IdP SSO URL %q is not an http(s) URL", idp.ssoURL)
	}
	for _, kd := range d.childrenNamed(nsMD, "KeyDescriptor") {
		if use := kd.attr("use"); use != "" && use != "signing" {
			continue
		}
		kd.walk(func(n *node) {
			if !n.is(nsDSig, "X509Certificate") {
				return
			}
			der, err := base64.StdEncoding.DecodeString(stripSpace(n.textContent()))
			if err != nil {
				return
			}
			pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			pub, subj, err := t.CertPublicKey(pemCert)
			if err == nil {
				idp.keys = append(idp.keys, pub)
				idp.subjects = append(idp.subjects, subj)
			}
		})
	}
	if len(idp.keys) == 0 {
		return nil, errors.New("IdP metadata: no usable signing certificate")
	}
	return idp, nil
}

// IdPSummary describes the configured SAML IdP (for `sso show`).
func (p *Provider) IdPSummary() string {
	if p.saml == nil {
		return ""
	}
	return fmt.Sprintf("IdP %s, SSO %s, %d signing key(s): %s", p.saml.entityID, p.saml.ssoURL, len(p.saml.keys), strings.Join(p.saml.subjects, "; "))
}

func (p *Provider) samlLoginURL(returnTo string) (string, error) {
	rnd, err := p.random(20)
	if err != nil {
		return "", err
	}
	id := "_" + rnd
	relay, err := p.random(16)
	if err != nil {
		return "", err
	}
	req := fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" AssertionConsumerServiceURL="%s" ProtocolBinding="%s"><saml:Issuer>%s</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>`,
		nsSAMLP, nsSAML, id, p.now().UTC().Format(time.RFC3339), html.EscapeString(p.saml.ssoURL),
		html.EscapeString(p.url(PathACS)), bindPOST, html.EscapeString(p.SPEntityID()))
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	_, _ = w.Write([]byte(req))
	_ = w.Close()
	p.addPending(id, pending{returnTo: returnTo})
	p.addPending("relay:"+relay, pending{returnTo: id})
	q := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(buf.Bytes())}, "RelayState": {relay}}
	sep := "?"
	if strings.Contains(p.saml.ssoURL, "?") {
		sep = "&"
	}
	return p.saml.ssoURL + sep + q.Encode(), nil
}

// SPMetadata is this service provider's SAML metadata, to register at the IdP.
func (p *Provider) SPMetadata() []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="%s" entityID="%s">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="%s">
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:NameIDFormat>%s</md:NameIDFormat>
    <md:AssertionConsumerService Binding="%s" Location="%s" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
`, nsMD, html.EscapeString(p.SPEntityID()), nsSAMLP, nidTransient, bindPOST, html.EscapeString(p.url(PathACS))))
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
}

// samlACS validates a SAML Response posted by the browser.
func (p *Provider) samlACS(r *http.Request) (Identity, string, error) {
	if err := r.ParseForm(); err != nil {
		return Identity{}, "", err
	}
	raw, err := base64.StdEncoding.DecodeString(stripSpace(r.PostForm.Get("SAMLResponse")))
	if err != nil || len(raw) == 0 {
		return Identity{}, "", errors.New("no SAMLResponse in the POST")
	}
	id, reqID, err := p.validateResponse(raw)
	if err != nil {
		return Identity{}, "", err
	}
	pend, ok := p.takePending(reqID)
	if !ok {
		return Identity{}, "", errors.New("SAML response answers no login started here (or it was already used)")
	}
	if rs := r.PostForm.Get("RelayState"); rs != "" {
		if rp, ok := p.takePending("relay:" + rs); !ok || rp.returnTo != reqID {
			return Identity{}, "", errors.New("SAML RelayState does not match the login")
		}
	}
	return id, pend.returnTo, nil
}

// validateResponse checks everything about a Response except that it
// answers one of our requests (returned as reqID for the caller to check).
func (p *Provider) validateResponse(raw []byte) (Identity, string, error) {
	root, err := parseXML(raw)
	if err != nil {
		return Identity{}, "", fmt.Errorf("SAML response: %w", err)
	}
	if !root.is(nsSAMLP, "Response") || root.attr("Version") != "2.0" {
		return Identity{}, "", errors.New("not a SAML 2.0 Response")
	}
	// IDs must be unique, or a signature reference could point elsewhere
	ids := map[string]int{}
	root.walk(func(n *node) {
		if v := n.attr("ID"); v != "" {
			ids[v]++
		}
	})
	for v, c := range ids {
		if c > 1 {
			return Identity{}, "", fmt.Errorf("SAML response repeats ID %q", v)
		}
	}
	now := p.now()
	acs := p.url(PathACS)
	if d := root.attr("Destination"); d != "" && d != acs {
		return Identity{}, "", fmt.Errorf("SAML response is for %q, not %q", d, acs)
	}
	reqID := root.attr("InResponseTo")
	if reqID == "" {
		return Identity{}, "", errors.New("unsolicited SAML response (no InResponseTo): start the login from pqmesh")
	}
	if iss := root.child(nsSAML, "Issuer"); iss != nil && iss.textContent() != p.saml.entityID {
		return Identity{}, "", fmt.Errorf("SAML response issuer %q is not the configured IdP", iss.textContent())
	}
	st := root.child(nsSAMLP, "Status")
	var code string
	if st != nil {
		if sc := st.child(nsSAMLP, "StatusCode"); sc != nil {
			code = sc.attr("Value")
		}
	}
	if code != statusOK {
		return Identity{}, "", fmt.Errorf("the IdP refused the login (status %s)", code)
	}
	if len(root.childrenNamed(nsSAML, "EncryptedAssertion")) > 0 {
		return Identity{}, "", errors.New("the IdP encrypted the assertion: configure it not to encrypt for this SP " +
			"(Shibboleth: encryptAssertions=\"false\" in the relying-party override); the browser path is protected by TLS/IPsec")
	}
	as := root.childrenNamed(nsSAML, "Assertion")
	if len(as) != 1 {
		return Identity{}, "", fmt.Errorf("SAML response must carry exactly one assertion, has %d", len(as))
	}
	a := as[0]
	respSigned := len(root.childrenNamed(nsDSig, "Signature")) > 0
	asrtSigned := len(a.childrenNamed(nsDSig, "Signature")) > 0
	if !respSigned && !asrtSigned {
		return Identity{}, "", errors.New("SAML response and assertion are both unsigned")
	}
	if respSigned {
		if err := verifyEnveloped(p.tool, root, p.saml.keys); err != nil {
			return Identity{}, "", fmt.Errorf("SAML response signature: %w", err)
		}
	}
	if asrtSigned {
		if err := verifyEnveloped(p.tool, a, p.saml.keys); err != nil {
			return Identity{}, "", fmt.Errorf("SAML assertion signature: %w", err)
		}
	}
	// From here on only the verified assertion node is read.
	if iss := a.child(nsSAML, "Issuer"); iss == nil || iss.textContent() != p.saml.entityID {
		return Identity{}, "", errors.New("assertion issuer is not the configured IdP")
	}
	cond := a.child(nsSAML, "Conditions")
	if cond == nil {
		return Identity{}, "", errors.New("assertion has no Conditions")
	}
	if nb := cond.attr("NotBefore"); nb != "" {
		t, err := parseTime(nb)
		if err != nil || now.Add(clockSkew).Before(t) {
			return Identity{}, "", errors.New("assertion is not valid yet (check the clocks)")
		}
	}
	na, err := parseTime(cond.attr("NotOnOrAfter"))
	if err != nil || !now.Add(-clockSkew).Before(na) {
		return Identity{}, "", errors.New("assertion has expired")
	}
	audOK := false
	ars := cond.childrenNamed(nsSAML, "AudienceRestriction")
	for _, ar := range ars {
		ok := false
		for _, au := range ar.childrenNamed(nsSAML, "Audience") {
			if au.textContent() == p.SPEntityID() {
				ok = true
			}
		}
		if !ok {
			return Identity{}, "", fmt.Errorf("assertion is meant for another service (audience is not %q)", p.SPEntityID())
		}
		audOK = true
	}
	if !audOK {
		return Identity{}, "", errors.New("assertion has no audience restriction")
	}
	subj := a.child(nsSAML, "Subject")
	if subj == nil {
		return Identity{}, "", errors.New("assertion has no Subject")
	}
	confirmed := false
	for _, sc := range subj.childrenNamed(nsSAML, "SubjectConfirmation") {
		if sc.attr("Method") != cmBearer {
			continue
		}
		d := sc.child(nsSAML, "SubjectConfirmationData")
		if d == nil || d.attr("Recipient") != acs || (d.attr("InResponseTo") != "" && d.attr("InResponseTo") != reqID) {
			continue
		}
		t, err := parseTime(d.attr("NotOnOrAfter"))
		if err != nil || !now.Add(-clockSkew).Before(t) {
			continue
		}
		confirmed = true
	}
	if !confirmed {
		return Identity{}, "", errors.New("assertion has no valid bearer subject confirmation for this SP")
	}
	if a.child(nsSAML, "AuthnStatement") == nil {
		return Identity{}, "", errors.New("assertion has no AuthnStatement")
	}
	aid := a.attr("ID")
	p.mu.Lock()
	_, replay := p.replay[aid]
	if !replay {
		p.replay[aid] = na.Add(clockSkew)
	}
	p.mu.Unlock()
	if replay {
		return Identity{}, "", errors.New("this SAML assertion was already used (replay)")
	}

	attrs := map[string][]string{}
	if as := a.child(nsSAML, "AttributeStatement"); as != nil {
		for _, at := range as.childrenNamed(nsSAML, "Attribute") {
			var vals []string
			for _, v := range at.childrenNamed(nsSAML, "AttributeValue") {
				vals = append(vals, v.textContent())
			}
			for _, k := range []string{at.attr("Name"), at.attr("FriendlyName")} {
				if k != "" {
					attrs[k] = append(attrs[k], vals...)
				}
			}
		}
	}
	cfg := p.SAML
	pick := func(names []string) []string {
		for _, n := range names {
			if v := attrs[n]; len(v) > 0 {
				return v
			}
		}
		return nil
	}
	userAttrs := cfg.UsernameAttrs
	if len(userAttrs) == 0 {
		userAttrs = []string{OIDeduPersonPrincipalName, "eduPersonPrincipalName", OIDmail, "mail", OIDuid, "uid"}
	}
	groupAttrs := cfg.GroupAttrs
	if len(groupAttrs) == 0 {
		groupAttrs = []string{OIDisMemberOf, "isMemberOf", "memberOf", "groups"}
	}
	emailAttrs := cfg.EmailAttrs
	if len(emailAttrs) == 0 {
		emailAttrs = []string{OIDmail, "mail", "email"}
	}
	var user string
	if v := pick(userAttrs); len(v) > 0 {
		user = v[0]
	} else if nid := subj.child(nsSAML, "NameID"); nid != nil && nid.attr("Format") != nidTransient {
		user = nid.textContent()
	}
	if user == "" {
		return Identity{}, "", errors.New("the IdP released no user name attribute (eduPersonPrincipalName, mail or uid)")
	}
	u, err := normaliseUser(user)
	if err != nil {
		return Identity{}, "", err
	}
	id := Identity{User: u, Groups: pick(groupAttrs), Via: "saml"}
	if v := pick(emailAttrs); len(v) > 0 {
		id.Email = v[0]
	}
	return id, reqID, nil
}
