// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// The Windows overlay setup is rendered here, without a build tag, so that
// its tests run everywhere; overlay_windows.go runs it.

// gatewayMAC is the link-layer address of the overlay "gateway" and of every
// peer in the pqmesh adapter's ARP table (locally administered).
const gatewayMAC = "02-00-00-00-00-01"

// overlayScript renders the PowerShell that brings the adapter, its ARP
// entries, routes and NRPT rules to the state the netmap asks for. Every value
// it embeds is an address, a prefix or a validated DNS name.
func overlayScript(m *netmap.NetMap) (string, error) {
	if !m.OverlayCIDR.IsValid() || !m.OverlayCIDR.Contains(m.Self.OverlayIP) {
		return "", fmt.Errorf("netmap has no overlay range containing %s", m.Self.OverlayIP)
	}
	gw := m.ControlOverlayIP
	if !gw.IsValid() || gw == m.Self.OverlayIP {
		return "", fmt.Errorf("netmap has no control node address to use as the overlay gateway")
	}
	q := func(xs []string) string {
		if len(xs) == 0 {
			return "@()"
		}
		return "@('" + strings.Join(xs, "','") + "')"
	}
	peers := []string{gw.String()}
	nets := []string{m.OverlayCIDR.String()}
	seen := map[string]bool{}
	for _, p := range m.Peers {
		peers = append(peers, p.OverlayIP.String())
		for _, r := range p.Routes {
			if !seen[r.String()] {
				seen[r.String()] = true
				nets = append(nets, r.String())
			}
		}
	}
	var dns []string
	for _, d := range m.DNS {
		if err := netmap.ValidateDomain(d.Domain); err != nil {
			return "", err
		}
		var sv []string
		for _, a := range d.Servers {
			sv = append(sv, a.String())
		}
		dns = append(dns, fmt.Sprintf("@{ns=@('.%[1]s','%[1]s'); servers=%[2]s}", d.Domain, q(sv)))
	}
	dnsList := "@()"
	if len(dns) > 0 {
		dnsList = "@(" + strings.Join(dns, ", ") + ")"
	}
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$name = '%[1]s'; $ip = '%[2]s'; $plen = %[3]d; $gw = '%[4]s'; $mac = '%[5]s'
$peers = %[6]s; $nets = %[7]s; $dns = %[8]s
$a = Get-NetAdapter -Name $name -ErrorAction SilentlyContinue
if (-not $a) { throw "no network adapter named $($name): run 'pqmeshd install-adapter' (as administrator)" }
if ($a.Status -ne 'Up') { Enable-NetAdapter -Name $name -Confirm:$false }
$i = $a.ifIndex
foreach ($h in @(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
  if ($h.IPAddress -ne $ip -or $h.PrefixLength -ne $plen) { Remove-NetIPAddress -InterfaceIndex $i -IPAddress $h.IPAddress -Confirm:$false }
}
if (-not (Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $ip })) {
  New-NetIPAddress -InterfaceIndex $i -IPAddress $ip -PrefixLength $plen -PolicyStore ActiveStore | Out-Null
}
$want = @($peers | Select-Object -Unique)
$nb = @(Get-NetNeighbor -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue)
foreach ($n in $nb) {
  if ($n.LinkLayerAddress -eq $mac -and $want -notcontains $n.IPAddress) { Remove-NetNeighbor -InterfaceIndex $i -IPAddress $n.IPAddress -Confirm:$false }
}
foreach ($w in $want) {
  $n = $nb | Where-Object { $_.IPAddress -eq $w }
  if (-not $n -or $n.State -ne 'Permanent' -or $n.LinkLayerAddress -ne $mac) {
    if ($n) { Remove-NetNeighbor -InterfaceIndex $i -IPAddress $w -Confirm:$false -ErrorAction SilentlyContinue }
    New-NetNeighbor -InterfaceIndex $i -IPAddress $w -LinkLayerAddress $mac -State Permanent -PolicyStore ActiveStore | Out-Null
  }
}
foreach ($r in @(Get-NetRoute -InterfaceIndex $i -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) {
  $ours = $r.NextHop -eq $gw -or ($r.NextHop -eq '0.0.0.0' -and $r.RouteMetric -eq 1)
  if ($ours -and ($r.NextHop -ne $gw -or $nets -notcontains $r.DestinationPrefix)) {
    Remove-NetRoute -InterfaceIndex $i -DestinationPrefix $r.DestinationPrefix -NextHop $r.NextHop -Confirm:$false
  }
}
foreach ($p in $nets) {
  if (-not (Get-NetRoute -InterfaceIndex $i -DestinationPrefix $p -NextHop $gw -ErrorAction SilentlyContinue)) {
    New-NetRoute -InterfaceIndex $i -DestinationPrefix $p -NextHop $gw -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
  }
}
Set-DnsClient -InterfaceIndex $i -RegisterThisConnectionsAddress $false -ErrorAction SilentlyContinue
$rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'pqmesh' })
$key = { param($ns, $sv) (($ns | Sort-Object) -join ',') + '=' + ($sv -join ',') }
$wantDNS = @($dns | ForEach-Object { & $key $_.ns $_.servers })
$changed = $false
foreach ($r in $rules) {
  if ($wantDNS -notcontains (& $key $r.Namespace $r.NameServers)) { Remove-DnsClientNrptRule -Name $r.Name -Force; $changed = $true }
}
$haveDNS = @($rules | ForEach-Object { & $key $_.Namespace $_.NameServers })
foreach ($d in $dns) {
  if ($haveDNS -notcontains (& $key $d.ns $d.servers)) { Add-DnsClientNrptRule -Namespace $d.ns -NameServers $d.servers -Comment 'pqmesh' | Out-Null; $changed = $true }
}
if ($changed) { Clear-DnsClientCache }
# Tunnel packets are decrypted on the interface they arrived on, but are for
# the overlay address on this adapter. Weak host receive lets the connected
# interfaces accept them, with IP forwarding left off (charon runs with
# kernel-iph.enable_router = no), so the PC never routes between networks.
# Active store only: a restart clears it, and pqmeshd sets it again. Last, so
# a failure here is reported without holding up the routes and DNS above.
foreach ($f in @(Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected -ErrorAction SilentlyContinue)) {
  if ($f.ifIndex -ne $i -and $f.InterfaceAlias -notlike 'Loopback Pseudo-Interface*' -and $f.WeakHostReceive -ne 'Enabled') {
    Set-NetIPInterface -InterfaceIndex $f.ifIndex -AddressFamily IPv4 -WeakHostReceive Enabled -PolicyStore ActiveStore
  }
}`, AdapterName, m.Self.OverlayIP, m.OverlayCIDR.Bits(), gw, gatewayMAC, q(peers), q(nets), dnsList), nil
}

// withoutLocal returns a copy of m whose peers' routes leave out networks
// this device is directly on: in the office, a laptop reaches its own LAN
// directly, and routing that LAN into the tunnel could also capture the
// tunnel's own packets to the router.
func withoutLocal(m *netmap.NetMap, local []netip.Prefix) *netmap.NetMap {
	c := *m
	c.Peers = make([]netmap.Node, len(m.Peers))
	for i, p := range m.Peers {
		var keep []netip.Prefix
	next:
		for _, r := range p.Routes {
			for _, l := range local {
				if r.Overlaps(l) {
					continue next
				}
			}
			keep = append(keep, r)
		}
		p.Routes = keep
		c.Peers[i] = p
	}
	return &c
}
