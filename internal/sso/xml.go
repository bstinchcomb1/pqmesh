// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package sso

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// A minimal XML tree that keeps namespace prefixes exactly as written, which
// encoding/xml's unmarshalling does not. XML signatures are computed over the
// canonical form of the bytes as written, so the verifier must see them.

type node struct {
	elem     bool
	prefix   string // element prefix ("" = default namespace)
	local    string
	attrs    []attr // including xmlns declarations
	children []*node
	parent   *node
	text     string // character data (decoded) for text nodes
}

type attr struct {
	prefix, local, value string
}

func (a attr) isNS() bool { return a.prefix == "xmlns" || (a.prefix == "" && a.local == "xmlns") }

// maxXML bounds what we parse (a SAML response is a few tens of KB).
const maxXML = 1 << 20

func parseXML(b []byte) (*node, error) {
	if len(b) > maxXML {
		return nil, errors.New("XML document too large")
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	root := &node{elem: true}
	cur := root
	depth := 0
	for {
		t, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			depth++
			if depth > 64 {
				return nil, errors.New("XML nested too deeply")
			}
			n := &node{elem: true, prefix: t.Name.Space, local: t.Name.Local, parent: cur}
			for _, a := range t.Attr {
				n.attrs = append(n.attrs, attr{a.Name.Space, a.Name.Local, a.Value})
			}
			cur.children = append(cur.children, n)
			cur = n
		case xml.EndElement:
			depth--
			if cur.parent == nil {
				return nil, errors.New("unbalanced XML")
			}
			cur = cur.parent
		case xml.CharData:
			if cur != root {
				cur.children = append(cur.children, &node{text: string(t), parent: cur})
			}
		case xml.Directive:
			return nil, errors.New("XML with a DOCTYPE or other directive is not accepted")
		case xml.Comment, xml.ProcInst:
			// dropped: exclusive c14n without comments ignores comments; a
			// processing instruction inside a SAML message is not legitimate
		}
	}
	var top *node
	for _, c := range root.children {
		if c.elem {
			if top != nil {
				return nil, errors.New("more than one document element")
			}
			top = c
		}
	}
	if top == nil {
		return nil, errors.New("no document element")
	}
	top.parent = nil
	return top, nil
}

// nsURI resolves a prefix ("" = default) in scope at n.
func (n *node) nsURI(prefix string) (string, bool) {
	for e := n; e != nil; e = e.parent {
		for _, a := range e.attrs {
			if prefix == "" && a.prefix == "" && a.local == "xmlns" {
				return a.value, true
			}
			if prefix != "" && a.prefix == "xmlns" && a.local == prefix {
				return a.value, true
			}
		}
	}
	if prefix == "xml" {
		return "http://www.w3.org/XML/1998/namespace", true
	}
	return "", prefix == ""
}

func (n *node) ns() string { u, _ := n.nsURI(n.prefix); return u }

func (n *node) is(ns, local string) bool { return n.elem && n.local == local && n.ns() == ns }

// childrenNamed returns the element children with this namespace and name.
func (n *node) childrenNamed(ns, local string) []*node {
	var out []*node
	for _, c := range n.children {
		if c.is(ns, local) {
			out = append(out, c)
		}
	}
	return out
}

func (n *node) child(ns, local string) *node {
	if cs := n.childrenNamed(ns, local); len(cs) == 1 {
		return cs[0]
	}
	return nil
}

// attr returns an unprefixed attribute's value.
func (n *node) attr(local string) string {
	for _, a := range n.attrs {
		if a.prefix == "" && a.local == local {
			return a.value
		}
	}
	return ""
}

// textContent concatenates the node's text children (trimmed).
func (n *node) textContent() string {
	var b strings.Builder
	for _, c := range n.children {
		if !c.elem {
			b.WriteString(c.text)
		}
	}
	return strings.TrimSpace(b.String())
}

// walk visits n and every element below it.
func (n *node) walk(f func(*node)) {
	if !n.elem {
		return
	}
	f(n)
	for _, c := range n.children {
		c.walk(f)
	}
}

// ---- Exclusive XML Canonicalization 1.0, without comments ----
// https://www.w3.org/TR/xml-exc-c14n/

// canonicalize renders the subtree at apex, leaving out the node skip (the
// enveloped signature) and treating inclusive as the InclusiveNamespaces
// PrefixList ("#default" for the default namespace).
func canonicalize(apex, skip *node, inclusive []string) []byte {
	var b bytes.Buffer
	incl := map[string]bool{}
	for _, p := range inclusive {
		if p == "#default" {
			p = ""
		}
		incl[p] = true
	}
	var render func(n *node, rendered map[string]string)
	render = func(n *node, rendered map[string]string) {
		if n == skip {
			return
		}
		if !n.elem {
			b.WriteString(escapeText(n.text))
			return
		}
		// namespaces visibly utilised by this element and its attributes
		used := map[string]bool{n.prefix: true}
		var plain []attr
		for _, a := range n.attrs {
			if a.isNS() {
				continue
			}
			plain = append(plain, a)
			if a.prefix != "" && a.prefix != "xml" {
				used[a.prefix] = true
			}
		}
		for p := range incl {
			if _, ok := n.nsURI(p); ok {
				used[p] = true
			}
		}
		type nsDecl struct{ prefix, uri string }
		var decls []nsDecl
		next := map[string]string{}
		for k, v := range rendered {
			next[k] = v
		}
		for p := range used {
			if p == "xml" {
				continue
			}
			uri, _ := n.nsURI(p)
			prev, had := rendered[p]
			if p == "" {
				// the default namespace: output it when it differs from what
				// the nearest rendered ancestor declared ("" if none)
				if !had {
					prev = ""
				}
				if uri != prev {
					decls = append(decls, nsDecl{"", uri})
					next[""] = uri
				}
				continue
			}
			if !had || prev != uri {
				decls = append(decls, nsDecl{p, uri})
				next[p] = uri
			}
		}
		sort.Slice(decls, func(i, j int) bool { return decls[i].prefix < decls[j].prefix })
		sort.SliceStable(plain, func(i, j int) bool {
			ui, uj := attrNS(n, plain[i]), attrNS(n, plain[j])
			if ui != uj {
				return ui < uj
			}
			return plain[i].local < plain[j].local
		})
		name := qname(n.prefix, n.local)
		b.WriteString("<" + name)
		for _, d := range decls {
			if d.prefix == "" {
				b.WriteString(` xmlns="` + escapeAttr(d.uri) + `"`)
			} else {
				b.WriteString(" xmlns:" + d.prefix + `="` + escapeAttr(d.uri) + `"`)
			}
		}
		for _, a := range plain {
			b.WriteString(" " + qname(a.prefix, a.local) + `="` + escapeAttr(a.value) + `"`)
		}
		b.WriteString(">")
		for _, c := range n.children {
			render(c, next)
		}
		b.WriteString("</" + name + ">")
	}
	render(apex, map[string]string{})
	return b.Bytes()
}

func attrNS(n *node, a attr) string {
	if a.prefix == "" {
		return ""
	}
	u, _ := n.nsURI(a.prefix)
	return u
}

func qname(prefix, local string) string {
	if prefix == "" {
		return local
	}
	return prefix + ":" + local
}

func escapeText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	return r.Replace(s)
}

func escapeAttr(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
	return r.Replace(s)
}

func describe(n *node) string { return fmt.Sprintf("<%s>", qname(n.prefix, n.local)) }
