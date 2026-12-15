// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package ikepcap independently checks what actually went over the wire: it
// parses a packet capture, decodes IKEv2 messages, and (in the lab, when
// strongSwan's save-keys table is supplied) decrypts IKE_INTERMEDIATE /
// IKE_AUTH / CREATE_CHILD_SA to confirm ML-KEM-1024 key exchanges and
// ML-DSA-87 authentication. It also flags any plaintext overlay traffic.
//
// This is a verification tool, not part of the product data path; it uses
// Go's AES-GCM only to read lab captures.
package ikepcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
)

// Packet is one captured IP datagram of interest.
type Packet struct {
	N        int
	Src, Dst netip.AddrPort
	Proto    uint8 // 17 UDP, 50 ESP, other
	Payload  []byte
	NATT     bool // UDP-encapsulated (port 4500 with non-ESP marker handling)
	Inner    bool // true when Src/Dst are the IP header addresses of a non-IKE/ESP packet
}

const (
	linkEthernet = 1
	linkRaw      = 101
	linkSLL      = 113
	linkSLL2     = 276
)

// ReadPcap reads a classic pcap file and returns the IPv4/IPv6 packets.
func ReadPcap(path string) ([]Packet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var gh [24]byte
	if _, err := io.ReadFull(f, gh[:]); err != nil {
		return nil, err
	}
	var bo binary.ByteOrder
	switch binary.LittleEndian.Uint32(gh[:]) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
	default:
		return nil, errors.New("ikepcap: not a classic pcap file (pcapng is not supported; use tcpdump -w)")
	}
	link := bo.Uint32(gh[20:])
	var out []Packet
	n := 0
	for {
		var rh [16]byte
		if _, err := io.ReadFull(f, rh[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return out, nil
			}
			return nil, err
		}
		incl := bo.Uint32(rh[8:])
		if incl > 1<<20 {
			return nil, fmt.Errorf("ikepcap: bad record length %d", incl)
		}
		data := make([]byte, incl)
		if _, err := io.ReadFull(f, data); err != nil {
			return nil, err
		}
		n++
		ip, ok := stripLink(link, data)
		if !ok {
			continue
		}
		if p, ok := parseIP(ip); ok {
			p.N = n
			out = append(out, p)
		}
	}
}

func stripLink(link uint32, d []byte) ([]byte, bool) {
	switch link {
	case linkRaw:
		return d, true
	case linkEthernet:
		if len(d) < 14 {
			return nil, false
		}
		et := binary.BigEndian.Uint16(d[12:])
		off := 14
		for et == 0x8100 || et == 0x88a8 { // VLAN tags
			if len(d) < off+4 {
				return nil, false
			}
			et = binary.BigEndian.Uint16(d[off+2:])
			off += 4
		}
		if et != 0x0800 && et != 0x86dd {
			return nil, false
		}
		return d[off:], true
	case linkSLL:
		if len(d) < 16 {
			return nil, false
		}
		return d[16:], true
	case linkSLL2:
		if len(d) < 20 {
			return nil, false
		}
		return d[20:], true
	}
	return nil, false
}

func parseIP(b []byte) (Packet, bool) {
	if len(b) < 1 {
		return Packet{}, false
	}
	var src, dst netip.Addr
	var proto uint8
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return Packet{}, false
		}
		ihl := int(b[0]&0x0f) * 4
		tot := int(binary.BigEndian.Uint16(b[2:]))
		if tot > len(b) || ihl < 20 || tot < ihl {
			return Packet{}, false
		}
		if binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
			// IP fragment: the CNSA profile requires IKE fragmentation so
			// that this never happens for IKE; report it to the caller.
			return Packet{Src: netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), 0),
				Dst: netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), 0), Proto: 255}, true
		}
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		proto, l4 = b[9], b[ihl:tot]
	case 6:
		if len(b) < 40 {
			return Packet{}, false
		}
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		proto, l4 = b[6], b[40:]
	default:
		return Packet{}, false
	}
	p := Packet{Proto: proto}
	if proto == 17 && len(l4) >= 8 {
		sp, dp := binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
		p.Src, p.Dst, p.Payload = netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp), l4[8:]
		return p, true
	}
	p.Src, p.Dst, p.Payload = netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, 0), l4
	return p, true
}
