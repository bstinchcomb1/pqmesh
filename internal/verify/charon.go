// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package verify

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/ikepcap"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

// CharonOptions controls the charon checks.
type CharonOptions struct {
	ConnPrefix     string // only check connections with this prefix ("" = all)
	AllowLabKeylog bool   // downgrade a loaded save-keys plugin to WARN (lab captures only)
}

func versionAtLeast(have, want string) bool {
	h, w := strings.Split(have, "."), strings.Split(want, ".")
	for i := 0; i < 3; i++ {
		var a, b int
		if i < len(h) {
			a, _ = strconv.Atoi(strings.TrimFunc(h[i], func(r rune) bool { return r < '0' || r > '9' }))
		}
		if i < len(w) {
			b, _ = strconv.Atoi(w[i])
		}
		if a != b {
			return a > b
		}
	}
	return true
}

// CheckCharon runs all checks that query the daemon over VICI.
// It returns whether kernel-libipsec is the active data plane.
func CheckCharon(r *Report, c *vici.Client, o CharonOptions) (libipsec bool) {
	const L = "charon"
	if v, err := c.Command("version", nil); err != nil {
		r.add(L, "version", Fail, "version: %v", err)
	} else if !versionAtLeast(v.Str("version"), cnsa2.MinStrongSwan) {
		r.add(L, "version", Fail, "strongSwan %s < %s (no ML-DSA support)", v.Str("version"), cnsa2.MinStrongSwan)
	} else {
		r.add(L, "version", Pass, "%s %s on %s %s", v.Str("daemon"), v.Str("version"), v.Str("sysname"), v.Str("release"))
	}

	// Plugins.
	st, err := c.Command("stats", nil)
	if err != nil {
		r.add(L, "plugins", Fail, "stats: %v", err)
	} else {
		plugins := st.List("plugins")
		var forbidden, unknown []string
		keylog, wfp := false, false
		for _, p := range plugins {
			if p == "charon" {
				continue
			}
			if p == "kernel-libipsec" {
				libipsec = true
			}
			if p == "kernel-wfp" {
				wfp = true
			}
			bad := false
			for _, f := range cnsa2.ForbiddenPlugins {
				if p == f {
					bad = true
				}
			}
			switch {
			case p == "save-keys":
				keylog = true
			case bad:
				forbidden = append(forbidden, p)
			case !cnsa2.AllowedPlugins[p]:
				unknown = append(unknown, p)
			}
		}
		if len(forbidden) > 0 {
			r.add(L, "plugins", Fail, "plugins with their own crypto loaded: %s", strings.Join(forbidden, ", "))
		} else {
			r.add(L, "plugins", Pass, "%d plugins, none with own crypto: %s", len(plugins), strings.Join(plugins, " "))
		}
		if len(unknown) > 0 {
			r.add(L, "plugins-unreviewed", Warn, "plugins not on the reviewed list: %s", strings.Join(unknown, ", "))
		}
		switch {
		case keylog && o.AllowLabKeylog:
			r.add(L, "no-key-export", Warn, "save-keys is loaded (LAB ONLY: exports IKE/ESP keys for the wire check)")
		case keylog:
			r.add(L, "no-key-export", Fail, "save-keys plugin is loaded: session keys are written to disk")
		default:
			r.add(L, "no-key-export", Pass, "no key-export plugin loaded")
		}
		dp := "Linux kernel XFRM (kernel-netlink)"
		switch {
		case libipsec:
			dp = "userspace ESP via libipsec (crypto in the openssl plugin / FIPS provider)"
		case wfp:
			dp = "Windows kernel IPsec (kernel-wfp; ESP crypto in Windows CNG, outside the OpenSSL FIPS boundary)"
		}
		r.add(L, "data-plane", Info, "%s", dp)
	}

	// Algorithm provenance.
	algs, err := c.Command("get-algorithms", nil)
	if err != nil {
		r.add(L, "algorithm-provenance", Fail, "get-algorithms: %v", err)
	} else {
		var foreign []string
		n := 0
		for _, cat := range algs.Keys() {
			sec := algs.Sub(cat)
			if sec == nil {
				continue
			}
			for _, a := range sec.Keys() {
				n++
				p := sec.Str(a)
				if p != "openssl" && !(cat == "nonce-gen" && p == "nonce") {
					foreign = append(foreign, fmt.Sprintf("%s/%s[%s]", cat, a, p))
				}
			}
		}
		if len(foreign) > 0 {
			r.add(L, "algorithm-provenance", Fail, "algorithms implemented outside the openssl plugin: %s", strings.Join(foreign, ", "))
		} else {
			r.add(L, "algorithm-provenance", Pass, "all %d registered algorithms are served by the openssl plugin (FIPS provider refuses non-approved ones at runtime)", n)
		}
	}

	checkConns(r, c, o)
	checkSAs(r, c, o)
	checkCerts(r, c)
	return libipsec
}

func procList(m *vici.Message, k string) []string { return m.List(k) }

func checkConns(r *Report, c *vici.Client, o CharonOptions) {
	const L = "config"
	evs, err := c.Streamed("list-conns", "list-conn", nil)
	if err != nil {
		r.add(L, "connections", Fail, "list-conns: %v", err)
		return
	}
	count := 0
	for _, ev := range evs {
		for _, name := range ev.Keys() {
			if o.ConnPrefix != "" && !strings.HasPrefix(name, o.ConnPrefix) {
				continue
			}
			count++
			conn := ev.Sub(name)
			var problems []string
			if conn.Str("version") != "IKEv2" {
				problems = append(problems, "version="+conn.Str("version"))
			}
			props := conn.Sub("proposals")
			for _, pk := range props.Keys() {
				p := props.Sub(pk)
				if bad := subset(procList(p, "encr"), setOf("AES_GCM_16_256")); len(bad) > 0 {
					problems = append(problems, "IKE encr "+strings.Join(bad, ","))
				}
				if len(p.List("integ")) > 0 {
					problems = append(problems, "IKE integ "+strings.Join(p.List("integ"), ","))
				}
				if bad := subset(p.List("prf"), setOf("PRF_HMAC_SHA2_384", "PRF_HMAC_SHA2_512")); len(bad) > 0 || len(p.List("prf")) == 0 {
					problems = append(problems, "IKE prf "+strings.Join(p.List("prf"), ","))
				}
				if bad := subset(p.List("ke"), cnsa2.AllowedInitialKE); len(bad) > 0 || len(p.List("ke")) == 0 {
					problems = append(problems, "IKE ke "+strings.Join(p.List("ke"), ","))
				}
				if a := p.List("ake1"); len(a) != 1 || a[0] != cnsa2.RequiredADDKE {
					problems = append(problems, "IKE ake1="+strings.Join(a, ",")+" (must be exactly ML_KEM_1024)")
				}
				for i := 2; i <= 7; i++ {
					if a := p.List(fmt.Sprintf("ake%d", i)); len(a) > 0 {
						problems = append(problems, fmt.Sprintf("IKE ake%d present", i))
					}
				}
			}
			if conn.Str("rekey_time") != "0" {
				problems = append(problems, "IKE rekey_time="+conn.Str("rekey_time")+" (pqmesh reauthenticates instead of rekeying IKE SAs)")
			}
			for _, side := range []string{"local-1", "remote-1"} {
				if a := conn.Sub(side); a == nil || a.Str("class") != "public key" {
					problems = append(problems, side+" auth is not public key")
				}
			}
			if rm := conn.Sub("remote-1"); rm != nil && len(rm.List("cacerts")) == 0 {
				problems = append(problems, "remote has no pinned CA")
			}
			children := conn.Sub("children")
			for _, cn := range children.Keys() {
				ch := children.Sub(cn)
				if m := strings.ToUpper(ch.Str("mode")); m == "DROP" || m == "PASS" {
					if m == "PASS" {
						problems = append(problems, cn+" is a bypass (PASS) policy")
					}
					continue // a shunt never negotiates an SA
				}
				esp := ch.Sub("esp_proposals")
				for _, pk := range esp.Keys() {
					p := esp.Sub(pk)
					if bad := subset(p.List("encr"), setOf("AES_GCM_16_256")); len(bad) > 0 || len(p.List("encr")) == 0 {
						problems = append(problems, cn+" ESP encr "+strings.Join(p.List("encr"), ","))
					}
					if len(p.List("integ")) > 0 {
						problems = append(problems, cn+" ESP integ "+strings.Join(p.List("integ"), ","))
					}
					if bad := subset(p.List("ke"), setOf("ML_KEM_1024")); len(bad) > 0 {
						problems = append(problems, cn+" ESP ke "+strings.Join(bad, ","))
					}
				}
				if ah := ch.Sub("ah_proposals"); ah != nil && len(ah.Keys()) > 0 {
					problems = append(problems, cn+" uses AH")
				}
			}
			if len(problems) > 0 {
				r.add(L, "conn "+name, Fail, "%s", strings.Join(problems, "; "))
			} else {
				r.add(L, "conn "+name, Pass, "IKE %s, ESP %s, ML-DSA-87 CA pinned, IKE reauth %ss",
					cnsa2.IKEProposal, cnsa2.ESPProposal, conn.Str("reauth_time"))
			}
		}
	}
	if count == 0 {
		r.add(L, "connections", Warn, "no connections matching %q loaded", o.ConnPrefix)
	}
}

func checkSAs(r *Report, c *vici.Client, o CharonOptions) {
	const L = "live"
	evs, err := c.Streamed("list-sas", "list-sa", vici.NewMessage().Set("noblock", "yes"))
	if err != nil {
		r.add(L, "sas", Fail, "list-sas: %v", err)
		return
	}
	n, nchild := 0, 0
	for _, ev := range evs {
		for _, name := range ev.Keys() {
			if o.ConnPrefix != "" && !strings.HasPrefix(name, o.ConnPrefix) {
				continue
			}
			sa := ev.Sub(name)
			if sa.Str("state") != "ESTABLISHED" {
				r.add(L, "ike "+name, Info, "state %s (not inspected)", sa.Str("state"))
				continue
			}
			n++
			var problems []string
			if ks, ok := cnsa2.AllowedIKEEncr[sa.Str("encr-alg")]; !ok || strconv.Itoa(ks) != sa.Str("encr-keysize") {
				problems = append(problems, fmt.Sprintf("encr %s/%s", sa.Str("encr-alg"), sa.Str("encr-keysize")))
			}
			if sa.Str("integ-alg") != "" {
				problems = append(problems, "integ "+sa.Str("integ-alg"))
			}
			if !cnsa2.AllowedPRF[sa.Str("prf-alg")] {
				problems = append(problems, "prf "+sa.Str("prf-alg"))
			}
			if !cnsa2.AllowedInitialKE[sa.Str("dh-group")] {
				problems = append(problems, "ke "+sa.Str("dh-group"))
			}
			if sa.Str("ake1") != cnsa2.RequiredADDKE {
				problems = append(problems, "ake1="+sa.Str("ake1"))
			}
			for i := 2; i <= 7; i++ {
				if v := sa.Str(fmt.Sprintf("ake%d", i)); v != "" {
					problems = append(problems, fmt.Sprintf("ake%d=%s", i, v))
				}
			}
			detail := fmt.Sprintf("%s <-> %s: %s-%s/%s/%s/%s+%s", sa.Str("local-id"), sa.Str("remote-id"),
				sa.Str("encr-alg"), sa.Str("encr-keysize"), sa.Str("prf-alg"), sa.Str("dh-group"), "KE1", sa.Str("ake1"))
			if len(problems) > 0 {
				r.add(L, "ike "+name, Fail, "%s: %s", detail, strings.Join(problems, "; "))
			} else {
				r.add(L, "ike "+name, Pass, "%s", detail)
			}
			children := sa.Sub("child-sas")
			if children == nil {
				continue
			}
			for _, cn := range children.Keys() {
				ch := children.Sub(cn)
				if ch.Str("state") != "INSTALLED" {
					continue
				}
				nchild++
				var cp []string
				if ch.Str("protocol") != "ESP" {
					cp = append(cp, "protocol "+ch.Str("protocol"))
				}
				if ks, ok := cnsa2.AllowedESPEncr[ch.Str("encr-alg")]; !ok || strconv.Itoa(ks) != ch.Str("encr-keysize") {
					cp = append(cp, fmt.Sprintf("encr %s/%s", ch.Str("encr-alg"), ch.Str("encr-keysize")))
				}
				if ch.Str("integ-alg") != "" {
					cp = append(cp, "integ "+ch.Str("integ-alg"))
				}
				if !cnsa2.AllowedChildKE[ch.Str("dh-group")] {
					cp = append(cp, "pfs "+ch.Str("dh-group"))
				}
				d := fmt.Sprintf("%s %s %s-%s %v <-> %v", ch.Str("mode"), ch.Str("protocol"), ch.Str("encr-alg"),
					ch.Str("encr-keysize"), ch.List("local-ts"), ch.List("remote-ts"))
				if len(cp) > 0 {
					r.add(L, "child "+name+"/"+cn, Fail, "%s: %s", d, strings.Join(cp, "; "))
				} else {
					r.add(L, "child "+name+"/"+cn, Pass, "%s", d)
				}
			}
		}
	}
	if n == 0 {
		r.add(L, "sas", Warn, "no established IKE SAs to inspect (send traffic first; trap policies are on-demand)")
	} else {
		r.add(L, "sas", Info, "%d IKE SAs and %d CHILD SAs inspected", n, nchild)
	}
}

func checkCerts(r *Report, c *vici.Client) {
	const L = "certs"
	evs, err := c.Streamed("list-certs", "list-cert", vici.NewMessage().Set("type", "X509"))
	if err != nil {
		r.add(L, "certificates", Fail, "list-certs: %v", err)
		return
	}
	if len(evs) == 0 {
		r.add(L, "certificates", Warn, "charon holds no X.509 certificates")
	}
	seen := map[string]bool{}
	var subjects []string
	for _, ev := range evs {
		der := []byte(ev.Str("data")) // VICI carries the raw DER bytes
		k, s, subj, err := ikepcap.CertOIDs(der)
		if err != nil {
			r.add(L, "certificate", Fail, "unparseable certificate: %v", err)
			continue
		}
		if seen[subj+k] {
			continue
		}
		seen[subj+k] = true
		subjects = append(subjects, subj)
		exp, expired, soon := expiry(der)
		switch {
		case k != cnsa2.OIDMLDSA87 || s != cnsa2.OIDMLDSA87:
			r.add(L, subj, Fail, "key %s / signature %s (ML-DSA-87 is %s)", oidName(k), oidName(s), cnsa2.OIDMLDSA87)
		case expired:
			r.add(L, subj, Fail, "ML-DSA-87, but%s", exp)
		case soon:
			r.add(L, subj, Warn, "ML-DSA-87%s: renewal is overdue (pqmesh-control serve renews 30 days ahead; check it is running, or run pqmesh-control renew)", exp)
		default:
			r.add(L, subj, Pass, "ML-DSA-87 key, ML-DSA-87 signature%s", exp)
		}
	}
	sort.Strings(subjects)
}

// expiry describes a certificate's validity: expired, or due within 14 days
// (the control server renews 30 days ahead, so that means renewal is failing).
func expiry(der []byte) (desc string, expired, soon bool) {
	na, err := ikepcap.CertNotAfter(der)
	if err != nil {
		return "", false, false
	}
	if time.Now().After(na) {
		return " EXPIRED " + na.Format("2006-01-02"), true, false
	}
	return ", valid until " + na.Format("2006-01-02"), false, time.Until(na) < 14*24*time.Hour
}

func oidName(o string) string {
	switch o {
	case cnsa2.OIDMLDSA44:
		return "ML-DSA-44"
	case cnsa2.OIDMLDSA65:
		return "ML-DSA-65"
	case cnsa2.OIDMLDSA87:
		return "ML-DSA-87"
	}
	return o
}
