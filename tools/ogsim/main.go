// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// ogsim fakes the parts of an Opengear appliance that matter to pqmesh, so
// the Opengear deployment can be exercised without hardware:
//
//	ogsim ipsecd   [--ports 500,4500]       the appliance's built-in IPsec owning UDP 500/4500
//	ogsim fwreload [--every 20s]            firewall config reloads that flush third-party rules
//	ogsim failover --link eth0 [--after 30s] [--restore 60s]   WAN loss -> cellular failover
//	ogsim radio --a IF --b IF [--delay 30ms --jitter 10ms --loss 0.01 --mtu 1428
//	            --drop-fragments --outage FILE --stats FILE]   a 5G radio link (no netem needed)
//
// It is a test tool only; nothing in a pqmesh deployment uses it.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ogsim ipsecd|fwreload|failover|radio [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	ports := fs.String("ports", "500,4500", "UDP ports the built-in IPsec holds")
	every := fs.Duration("every", 20*time.Second, "firewall reload interval")
	table := fs.String("table", "raw", "iptables table the reload flushes")
	link := fs.String("link", "eth0", "primary WAN link")
	after := fs.Duration("after", 30*time.Second, "fail the primary link after")
	restore := fs.Duration("restore", 0, "restore the link after this much downtime (0 = never)")
	ra := fs.String("a", "", "radio: device-side interface")
	rb := fs.String("b", "", "radio: carrier-side interface")
	delay := fs.Duration("delay", 30*time.Millisecond, "radio: one-way latency")
	jitter := fs.Duration("jitter", 10*time.Millisecond, "radio: latency jitter (+/-)")
	loss := fs.Float64("loss", 0.01, "radio: IP packet loss probability, each direction")
	mtu := fs.Int("mtu", 1428, "radio: path MTU; longer IP packets are dropped (0 = no limit)")
	dropFrags := fs.Bool("drop-fragments", true, "radio: drop IP fragments, as many carrier NATs do")
	outage := fs.String("outage", "", "radio: while this file exists, the link passes nothing")
	stats := fs.String("stats", "", "radio: write per-direction counters (JSON) here every second")
	_ = fs.Parse(os.Args[2:])
	log.SetPrefix("ogsim " + os.Args[1] + ": ")
	log.SetFlags(log.Ltime)

	switch os.Args[1] {
	case "ipsecd":
		for _, p := range strings.Split(*ports, ",") {
			c, err := net.ListenPacket("udp", ":"+strings.TrimSpace(p))
			if err != nil {
				log.Fatalf("bind udp/%s: %v", p, err)
			}
			go func(c net.PacketConn) {
				buf := make([]byte, 65535)
				for {
					n, from, err := c.ReadFrom(buf)
					if err != nil {
						return
					}
					log.Printf("built-in IPsec got %d bytes from %s on %s (not pqmesh: wrong port)", n, from, c.LocalAddr())
				}
			}(c)
			log.Printf("holding udp/%s like the appliance's own IPsec", p)
		}
		wait()
	case "fwreload":
		t := time.NewTicker(*every)
		for range t.C {
			out, err := exec.Command("iptables", "-t", *table, "-F").CombinedOutput()
			if err != nil {
				log.Printf("flush: %v %s", err, out)
				continue
			}
			log.Printf("firewall reload: flushed table %s (third-party rules gone)", *table)
		}
	case "radio":
		if *ra == "" || *rb == "" {
			log.Fatal("--a and --b are required")
		}
		radio(*ra, *rb, *delay, *jitter, *loss, *mtu, *dropFrags, *outage, *stats)
	case "failover":
		time.Sleep(*after)
		run("ip", "link", "set", *link, "down")
		log.Printf("WAN link %s down: traffic now leaves via the cellular modem", *link)
		if *restore > 0 {
			time.Sleep(*restore)
			run("ip", "link", "set", *link, "up")
			log.Printf("WAN link %s restored", *link)
		}
		wait()
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func run(args ...string) {
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		log.Printf("%s: %v %s", strings.Join(args, " "), err, out)
	}
}

func wait() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
}
