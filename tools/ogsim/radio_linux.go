// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// radioLink is a userspace stand-in for a cellular radio link: it copies
// Ethernet frames between two interfaces (AF_PACKET) and applies what a 5G
// path does to them. It exists because netem is not available everywhere.
//
//   - one-way latency with jitter (FIFO, so no reordering, like RLC in-order delivery)
//   - random loss of IP packets
//   - a path MTU: IP packets longer than --mtu are dropped (the carrier
//     neither fragments them nor sends ICMP), and with --drop-fragments any
//     IP fragment is dropped, as many carrier-grade NATs do
//   - an outage switch: while the file named by --outage exists, nothing passes
//
// It counts IP bytes in each direction (what a carrier bills) into --stats.
type radioLink struct {
	delay, jitter time.Duration
	loss          float64
	mtu           int
	dropFrags     bool
	outage        string

	up, down radioCounters // up: from the device (A) to the carrier (B)
}

type radioCounters struct {
	Packets, Bytes, Lost, TooBig, Fragments, Outage atomic.Int64
}

func (c *radioCounters) snapshot() map[string]int64 {
	return map[string]int64{"packets": c.Packets.Load(), "ip_bytes": c.Bytes.Load(), "lost": c.Lost.Load(),
		"too_big": c.TooBig.Load(), "fragments_dropped": c.Fragments.Load(), "outage_dropped": c.Outage.Load()}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func openPacket(ifname string) (int, int, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return -1, 0, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return -1, 0, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		syscall.Close(fd)
		return -1, 0, err
	}
	return fd, ifi.Index, nil
}

type frame struct {
	at   time.Time
	data []byte
}

// pump moves frames from one interface to the other, one direction.
func (r *radioLink) pump(from, to, toIdx int, c *radioCounters) {
	q := make(chan frame, 4096)
	go func() { // sender: holds each frame until its delivery time, in order
		for f := range q {
			if d := time.Until(f.at); d > 0 {
				time.Sleep(d)
			}
			_ = syscall.Sendto(to, f.data, 0, &syscall.SockaddrLinklayer{Ifindex: toIdx})
		}
	}()
	var last time.Time
	buf := make([]byte, 65536)
	for {
		n, sa, err := syscall.Recvfrom(from, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			log.Fatalf("recv: %v", err)
		}
		if ll, ok := sa.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue // our own transmissions on this interface
		}
		if n < 14 {
			continue
		}
		if r.outage != "" {
			if _, err := os.Stat(r.outage); err == nil {
				c.Outage.Add(1)
				continue
			}
		}
		if binary.BigEndian.Uint16(buf[12:14]) == 0x0800 && n >= 34 { // IPv4
			ipLen := int(binary.BigEndian.Uint16(buf[16:18]))
			c.Packets.Add(1)
			c.Bytes.Add(int64(ipLen))
			fragField := binary.BigEndian.Uint16(buf[20:22])
			switch {
			case r.mtu > 0 && ipLen > r.mtu:
				c.TooBig.Add(1)
				continue
			case r.dropFrags && fragField&0x3fff != 0: // MF set or offset > 0
				c.Fragments.Add(1)
				continue
			case r.loss > 0 && rand.Float64() < r.loss:
				c.Lost.Add(1)
				continue
			}
		}
		at := time.Now().Add(r.delay)
		if r.jitter > 0 {
			at = at.Add(time.Duration(rand.Int64N(int64(2*r.jitter))) - r.jitter)
		}
		if at.Before(last) {
			at = last
		}
		last = at
		data := make([]byte, n)
		copy(data, buf[:n])
		select {
		case q <- frame{at, data}:
		default: // queue full: the radio buffer overflows
			c.Lost.Add(1)
		}
	}
}

func radio(a, b string, delay, jitter time.Duration, loss float64, mtu int, dropFrags bool, outage, stats string) {
	fa, ia, err := openPacket(a)
	if err != nil {
		log.Fatalf("%s: %v", a, err)
	}
	fb, ib, err := openPacket(b)
	if err != nil {
		log.Fatalf("%s: %v", b, err)
	}
	r := &radioLink{delay: delay, jitter: jitter, loss: loss, mtu: mtu, dropFrags: dropFrags, outage: outage}
	log.Printf("radio %s <-> %s: delay %s +/- %s, loss %.2f%%, path MTU %d, drop fragments %v",
		a, b, delay, jitter, loss*100, mtu, dropFrags)
	go r.pump(fa, fb, ib, &r.up)
	go r.pump(fb, fa, ia, &r.down)
	var mu sync.Mutex
	for range time.Tick(time.Second) {
		if stats == "" {
			continue
		}
		mu.Lock()
		b, _ := json.Marshal(map[string]any{"time": time.Now().UTC(), "uplink": r.up.snapshot(), "downlink": r.down.snapshot()})
		tmp := stats + ".tmp"
		if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err == nil {
			_ = os.Rename(tmp, stats)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		mu.Unlock()
	}
}
