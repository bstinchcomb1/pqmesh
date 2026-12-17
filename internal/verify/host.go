// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package verify

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/iptables"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// CheckOpenSSL verifies the FIPS provider setup the whole system relies on.
func CheckOpenSSL(r *Report, t ossl.Tool) {
	const L = "host/openssl"
	ps, err := t.Providers()
	if err != nil {
		r.add(L, "providers", Fail, "cannot run %s: %v", t.Bin, err)
		return
	}
	var fips *ossl.Provider
	var others []string
	for i := range ps {
		p := &ps[i]
		switch {
		case p.Name == "fips":
			fips = p
		case p.Name == "base":
		default:
			if p.Status == "active" {
				others = append(others, p.Name)
			}
		}
	}
	switch {
	case fips == nil || fips.Status != "active":
		r.add(L, "fips-provider", Fail, "OpenSSL FIPS provider is not active under %s", t.Conf)
	case fips.Version != cnsa2.FIPSProviderVersion:
		r.add(L, "fips-provider", Warn, "FIPS provider %s active, but CMVP #%s covers %s: not a validated build",
			fips.Version, cnsa2.CMVPCertificate, cnsa2.FIPSProviderVersion)
	default:
		r.add(L, "fips-provider", Pass, "OpenSSL FIPS Provider %s active (CMVP #%s)", fips.Version, cnsa2.CMVPCertificate)
	}
	if len(others) > 0 {
		r.add(L, "no-other-providers", Fail, "non-FIPS providers active: %s", strings.Join(others, ", "))
	} else {
		r.add(L, "no-other-providers", Pass, "only fips + base (encoders, no crypto) are active")
	}

	// Self-test + integrity check of the installed module.
	dir, _ := t.Run("version", "-m")
	mdir := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(dir), "MODULESDIR:")), `"`)
	cnf := filepath.Join(filepath.Dir(t.Conf), "fipsmodule.cnf")
	module := "fips.so"
	switch runtime.GOOS {
	case "windows":
		module = "fips.dll"
	case "darwin":
		module = "fips.dylib"
	}
	if out, err := t.Run("fipsinstall", "-module", filepath.Join(mdir, module), "-in", cnf, "-verify"); err != nil {
		r.add(L, "fips-selftest", Fail, "fipsinstall -verify failed: %v", err)
	} else {
		_ = out
		r.add(L, "fips-selftest", Pass, "module integrity MAC and power-up self-tests passed (%s)", cnf)
	}

	// Negative test: a non-approved algorithm must be refused.
	if _, err := t.Run("genpkey", "-algorithm", "X25519"); err == nil {
		r.add(L, "non-approved-refused", Fail, "X25519 key generation succeeded: a non-FIPS provider is reachable")
	} else {
		r.add(L, "non-approved-refused", Pass, "non-approved X25519 refused (no default provider reachable)")
	}

	kem, err := t.Run("list", "-kem-algorithms")
	if err == nil && regexp.MustCompile(`ML-KEM-1024.*@ fips`).MatchString(kem) {
		r.add(L, "ml-kem-1024", Pass, "ML-KEM-1024 provided by the FIPS provider")
	} else {
		r.add(L, "ml-kem-1024", Fail, "ML-KEM-1024 not available from the FIPS provider")
	}
	sig, err := t.Run("list", "-signature-algorithms")
	if err == nil && regexp.MustCompile(`ML-DSA-87.*@ fips`).MatchString(sig) {
		r.add(L, "ml-dsa-87", Pass, "ML-DSA-87 provided by the FIPS provider")
	} else {
		r.add(L, "ml-dsa-87", Fail, "ML-DSA-87 not available from the FIPS provider")
	}
}

// CheckCharonProcess inspects the running charon's memory map (Linux only):
// the FIPS module must be mapped and libcrypto must be the pinned build.
func CheckCharonProcess(r *Report, pidfile, osslPrefix string) {
	const L = "charon/process"
	b, err := os.ReadFile(pidfile)
	if err != nil {
		r.add(L, "fips-module-mapped", Info, "no pidfile %s (non-Linux or custom layout): skipped", pidfile)
		return
	}
	pid := strings.TrimSpace(string(b))
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%s/maps", pid))
	if err != nil {
		r.add(L, "fips-module-mapped", Info, "cannot read /proc/%s/maps: %v", pid, err)
		return
	}
	libs := map[string]bool{}
	for _, ln := range strings.Split(string(maps), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 6 && (strings.Contains(f[5], "libcrypto") || strings.HasSuffix(f[5], "/fips.so") ||
			strings.Contains(f[5], "libssl") || strings.Contains(f[5], "libgcrypt") || strings.Contains(f[5], "libbotan") ||
			strings.Contains(f[5], "libwolfssl") || strings.Contains(f[5], "libgmp")) {
			libs[f[5]] = true
		}
	}
	var fips, crypto []string
	var foreign []string
	for l := range libs {
		switch {
		case strings.HasSuffix(l, "/fips.so"):
			fips = append(fips, l)
		case strings.Contains(l, "libcrypto"):
			crypto = append(crypto, l)
			if !strings.HasPrefix(l, osslPrefix) {
				foreign = append(foreign, l)
			}
		default:
			foreign = append(foreign, l)
		}
	}
	if len(fips) == 1 && strings.HasPrefix(fips[0], osslPrefix) {
		r.add(L, "fips-module-mapped", Pass, "charon (pid %s) has %s loaded", pid, fips[0])
	} else {
		r.add(L, "fips-module-mapped", Fail, "charon (pid %s) fips.so mappings: %v", pid, fips)
	}
	if len(foreign) > 0 {
		r.add(L, "no-foreign-crypto-libs", Fail, "unexpected crypto libraries mapped: %s", strings.Join(foreign, ", "))
	} else {
		r.add(L, "no-foreign-crypto-libs", Pass, "only %s", strings.Join(crypto, ", "))
	}
}

// CheckAntiSpoof checks what makes overlay source addresses trustworthy when
// ESP runs in userspace (kernel-libipsec has no kernel "in" policies that
// drop plaintext packets claiming an overlay source). Either a raw-table
// iptables rule that drops overlay-sourced packets not arriving on the TUN
// device (what the Docker entrypoint installs: it leaves the appliance's
// other routing untouched) or strict rp_filter is accepted.
func CheckAntiSpoof(r *Report, libipsec bool, overlay string) {
	const L = "host/network"
	if runtime.GOOS == "windows" {
		r.add(L, "plaintext-bypass", Info, "Windows kernel IPsec: the tunnel filters require ESP for overlay traffic; not separately checked on Windows yet")
		return
	}
	if !libipsec {
		r.add(L, "plaintext-bypass", Info, "kernel XFRM data plane: inbound policies enforce ESP (see live/xfrm)")
		return
	}
	ipt, iptErr := iptables.For("raw")
	if out, err := exec.Command(ipt, "-t", "raw", "-S", "PREROUTING").Output(); iptErr == nil && err == nil {
		want := fmt.Sprintf("-A PREROUTING -s %s ! -i ipsec0 -m addrtype ! --src-type LOCAL -j DROP", overlay)
		for _, ln := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(ln) == want {
				r.add(L, "plaintext-bypass", Pass, "%s raw rule drops %s-sourced packets not arriving on ipsec0", ipt, overlay)
				return
			}
		}
	}
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			return "?"
		}
		return strings.TrimSpace(string(b))
	}
	// The kernel uses max(conf/all, conf/<dev>) for rp_filter.
	if read("/proc/sys/net/ipv4/conf/all/rp_filter") == "1" {
		r.add(L, "plaintext-bypass", Pass, "net.ipv4.conf.all.rp_filter=1: a packet claiming an overlay source is only accepted from the IPsec TUN device")
		return
	}
	var loose []string
	devs, _ := filepath.Glob("/proc/sys/net/ipv4/conf/*/rp_filter")
	for _, d := range devs {
		dev := filepath.Base(filepath.Dir(d))
		if dev == "all" || dev == "default" || dev == "lo" || strings.HasPrefix(dev, "ipsec") {
			continue
		}
		if read(d) != "1" {
			loose = append(loose, dev+"="+read(d))
		}
	}
	if len(loose) == 0 {
		r.add(L, "plaintext-bypass", Pass, "strict rp_filter on every underlay interface")
	} else {
		why := "the anti-spoof rule is missing"
		if iptErr != nil {
			why = iptErr.Error()
		}
		r.add(L, "plaintext-bypass", Fail, "no anti-spoof rule (%s) and rp_filter not strict (%s): with userspace ESP a spoofed plaintext packet could claim an overlay source address", why, strings.Join(loose, ", "))
	}
}

// CheckForwarding reports, on Windows, interfaces that forward IPv4 packets:
// strongSwan's EnableRouter() turned forwarding on for the whole PC until
// pqmesh switched it off (kernel-iph.enable_router = no). Forwarding seen now
// was turned on by something else (Hyper-V and WSL virtual switches do), so
// it is a warning, not a failure. Elsewhere a node may route on purpose
// (subnet routes), and the check is skipped.
func CheckForwarding(r *Report) {
	if runtime.GOOS != "windows" {
		return
	}
	const L = "host/network"
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.Forwarding -eq 'Enabled' } | ForEach-Object { $_.InterfaceAlias }`).Output()
	if err != nil {
		r.add(L, "ip-forwarding", Info, "cannot read interfaces: %v", err)
		return
	}
	var on []string
	for _, ln := range strings.Split(string(out), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			on = append(on, ln)
		}
	}
	if len(on) == 0 {
		r.add(L, "ip-forwarding", Pass, "no interface forwards IPv4: this PC does not route between its networks")
		return
	}
	r.add(L, "ip-forwarding", Warn, "IPv4 forwarding is on for %s: this PC routes between those networks (not pqmesh: Hyper-V and WSL switches turn it on)", strings.Join(on, ", "))
}

// CheckFailClosed verifies that traffic to overlay addresses without a tunnel
// cannot leak to the underlay: the main routing table must hold an
// unreachable/blackhole/prohibit route for the overlay range (Linux).
func CheckFailClosed(r *Report, overlay string) {
	const L = "host/network"
	if runtime.GOOS == "windows" {
		checkFailClosedWindows(r, overlay)
		return
	}
	out, err := exec.Command("ip", "-4", "route", "show", "table", "main").Output()
	if err != nil {
		r.add(L, "overlay-fail-closed", Info, "cannot read routes (non-Linux?): %v", err)
		return
	}
	for _, ln := range strings.Split(string(out), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 2 && (f[0] == "unreachable" || f[0] == "blackhole" || f[0] == "prohibit") && f[1] == overlay {
			r.add(L, "overlay-fail-closed", Pass, "%s route for %s: overlay traffic without a tunnel is dropped, never sent in the clear", f[0], overlay)
			return
		}
	}
	r.add(L, "overlay-fail-closed", Fail, "no unreachable route for %s in the main table: traffic to an overlay address without a tunnel would leak via the default route", overlay)
}

// On Windows the overlay range must be routed to pqmesh's loopback adapter
// via a next hop whose ARP entry is permanent: the adapter delivers nothing,
// so traffic to an overlay address with no tunnel is dropped there. Windows
// routes around a next hop whose ARP entry is "Unreachable", so an on-link
// route alone would let such traffic follow the default route in the clear.
func checkFailClosedWindows(r *Report, overlay string) {
	const L = "host/network"
	if _, err := netip.ParsePrefix(overlay); err != nil {
		r.add(L, "overlay-fail-closed", Fail, "bad overlay prefix %q", overlay)
		return
	}
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", fmt.Sprintf(
		`$r = Get-NetRoute -DestinationPrefix '%s' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
if ($r) { $n = Get-NetNeighbor -InterfaceIndex $r.ifIndex -IPAddress $r.NextHop -ErrorAction SilentlyContinue; "$($r.InterfaceAlias) $($r.NextHop) $($n.State)" }`, overlay)).Output()
	if err != nil {
		r.add(L, "overlay-fail-closed", Info, "cannot read routes: %v", err)
		return
	}
	f := strings.Fields(string(out))
	if len(f) == 3 && f[0] == "pqmesh" && f[1] != "0.0.0.0" && f[2] == "Permanent" {
		r.add(L, "overlay-fail-closed", Pass, "%s is routed to the pqmesh adapter via %s (permanent ARP entry): overlay traffic without a tunnel is dropped, never sent in the clear", overlay, f[1])
		return
	}
	r.add(L, "overlay-fail-closed", Fail, "best route for %s is %q, want the pqmesh adapter via a gateway with a permanent ARP entry: overlay traffic without a tunnel could leave in the clear", overlay, strings.TrimSpace(string(out)))
}
