// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// pqverify: check that a pqmesh node (and optionally a packet capture) is
// CNSA 2.0 compliant and uses only the OpenSSL FIPS provider.
//
//	pqverify                                   # local node, human-readable
//	pqverify --json report.json                # also write JSON
//	pqverify --pcap wire.pcap [--ike-keys t]   # add the on-the-wire check
//	pqverify --no-host --pcap wire.pcap        # capture only (e.g. from a SPAN port)
//
// Exit status: 0 compliant, 1 not compliant, 2 usage error.
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/bstinchcomb1/pqmesh/internal/ossl"
	"github.com/bstinchcomb1/pqmesh/internal/swancfg"
	"github.com/bstinchcomb1/pqmesh/internal/verify"
	"github.com/bstinchcomb1/pqmesh/internal/version"
	"github.com/bstinchcomb1/pqmesh/internal/vici"
)

func main() {
	uri := flag.String("vici", vici.DefaultURI, "charon VICI URI")
	pidfile := flag.String("pidfile", "/run/pqmesh/charon.pid", "charon pid file (Linux process check)")
	overlay := flag.String("overlay", "100.96.0.0/12", "overlay CIDR")
	pcap := flag.String("pcap", "", "packet capture (classic pcap) to analyse")
	keys := flag.String("ike-keys", "", "strongSwan save-keys ikev2_decryption_table (lab only)")
	jsonOut := flag.String("json", "", "write JSON report here")
	noHost := flag.Bool("no-host", false, "skip host/charon checks (capture only)")
	allConns := flag.Bool("all-conns", false, "check every connection, not only pqmesh-*")
	labKeylog := flag.Bool("allow-lab-keylog", false, "treat a loaded save-keys plugin as WARN (lab captures)")
	failOnWarn := flag.Bool("fail-on-warn", false, "exit non-zero on WARN too (CI)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.CommandLine.SetOutput(os.Stdout)
	flag.Usage = func() {
		fmt.Print(`pqverify: check that this pqmesh node, and optionally a packet capture, is
CNSA 2.0 compliant and uses only the OpenSSL FIPS provider

Usage:
  pqverify                                   check the local node (charon, keys, certificates, SAs)
  pqverify --json report.json                also write a JSON report
  pqverify --pcap wire.pcap [--ike-keys T]   add the on-the-wire check of a capture
  pqverify --no-host --pcap wire.pcap        capture only (e.g. from a SPAN port)

Exit status: 0 compliant, 1 not compliant, 2 usage error.
Environment: PQMESH_OPENSSL (OpenSSL FIPS install prefix, default /opt/pqmesh/openssl).
See pqverify(8).

Flags:
`)
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("pqverify"))
		return
	}

	ov, err := netip.ParsePrefix(*overlay)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqverify: bad --overlay:", err)
		os.Exit(2)
	}
	r := verify.NewReport()
	if !*noHost {
		t := ossl.Default()
		verify.CheckOpenSSL(r, t)
		verify.CheckCharonProcess(r, *pidfile, filepath.Dir(filepath.Dir(t.Bin)))
		c, err := vici.Dial(*uri)
		if err != nil {
			r.Results = append(r.Results, verify.Result{Layer: "charon", Check: "vici", Status: verify.Fail,
				Detail: fmt.Sprintf("cannot connect to %s: %v", *uri, err)})
		} else {
			prefix := swancfg.ConnPrefix
			if *allConns {
				prefix = ""
			}
			libipsec := verify.CheckCharon(r, c, verify.CharonOptions{ConnPrefix: prefix, AllowLabKeylog: *labKeylog})
			c.Close()
			verify.CheckAntiSpoof(r, libipsec, ov.String())
			verify.CheckFailClosed(r, ov.String())
			verify.CheckForwarding(r)
		}
	}
	if *pcap != "" {
		verify.CheckWire(r, *pcap, *keys, ov)
	}
	r.WriteText(os.Stdout)
	if *jsonOut != "" {
		if err := r.WriteJSON(*jsonOut); err != nil {
			fmt.Fprintln(os.Stderr, "pqverify:", err)
		}
	}
	if !r.Compliant() || (*failOnWarn && r.Counts()[verify.Warn] > 0) {
		os.Exit(1)
	}
}
