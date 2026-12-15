// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package ikepcap

import (
	"encoding/binary"
	"net/netip"
	"sort"
)

// SA groups the messages of one IKE SA (keyed by initiator SPI).
type SA struct {
	SPIi     uint64
	SPIr     uint64
	Messages []*Message // in capture order, fragments reassembled when decrypted
}

// Exchanges returns the messages of a given exchange type.
func (s *SA) Exchanges(t uint8) []*Message {
	var r []*Message
	for _, m := range s.Messages {
		if m.Exchange == t {
			r = append(r, m)
		}
	}
	return r
}

// Report is the result of analysing a capture.
type Report struct {
	Packets     int
	IKEMessages int
	SAs         []*SA
	ESPBySPI    map[uint32]int
	IPFragments int
	// Plaintext lists capture packet numbers of unencrypted packets whose
	// source or destination is inside the overlay prefix (should be empty).
	Plaintext []int
	Decrypted int
}

// Analyze decodes the capture. keys may be nil (no decryption).
func Analyze(pkts []Packet, keys *KeyTable, overlay netip.Prefix) *Report {
	r := &Report{Packets: len(pkts), ESPBySPI: map[uint32]int{}}
	bySPI := map[uint64]*SA{}
	var order []uint64
	frags := map[[3]uint64][]*Message{}   // (spii, msgid|resp, total) -> fragments
	flows := map[[2]netip.AddrPort]bool{} // UDP flows that carried IKE (NAT-T style)

	for _, p := range pkts {
		switch {
		case p.Proto == 255:
			r.IPFragments++
			continue
		case p.Proto == 50:
			if len(p.Payload) >= 4 {
				r.ESPBySPI[binary.BigEndian.Uint32(p.Payload)]++
			}
			continue
		case p.Proto == 17:
			if m, ok := ParseIKE(p); ok {
				r.IKEMessages++
				flows[[2]netip.AddrPort{p.Src, p.Dst}] = true
				flows[[2]netip.AddrPort{p.Dst, p.Src}] = true
				sa := bySPI[m.SPIi]
				if sa == nil {
					sa = &SA{SPIi: m.SPIi}
					bySPI[m.SPIi] = sa
					order = append(order, m.SPIi)
				}
				if m.SPIr != 0 {
					sa.SPIr = m.SPIr
				}
				if m.Encrypted && keys != nil {
					if m.Fragment[1] > 1 {
						k := [3]uint64{m.SPIi, uint64(m.MsgID)<<1 | b2u(m.Response), uint64(m.Fragment[1])}
						frags[k] = append(frags[k], m)
						if len(frags[k]) == int(m.Fragment[1]) {
							if full := reassemble(frags[k], keys); full != nil {
								sa.Messages = append(sa.Messages, full)
								r.Decrypted++
							}
						}
						continue
					}
					next, pt, err := keys.decrypt(m, m.raw)
					if err != nil {
						m.DecryptError = err.Error()
					} else {
						m.Decrypted = true
						r.Decrypted++
						walk(m, next, pt, nil, pt)
					}
				}
				sa.Messages = append(sa.Messages, m)
				continue
			}
			// ESP-in-UDP (RFC 3948): non-zero SPI on 4500 or on any flow that
			// carried IKE with a non-ESP marker (custom ports, e.g. Opengear).
			if p.Src.Port() != 500 && p.Dst.Port() != 500 && len(p.Payload) >= 8 &&
				binary.BigEndian.Uint32(p.Payload) != 0 &&
				(p.Src.Port() == 4500 || p.Dst.Port() == 4500 || flows[[2]netip.AddrPort{p.Src, p.Dst}]) {
				r.ESPBySPI[binary.BigEndian.Uint32(p.Payload)]++
				continue
			}
		}
		if overlay.IsValid() && (overlay.Contains(p.Src.Addr()) || overlay.Contains(p.Dst.Addr())) {
			r.Plaintext = append(r.Plaintext, p.N)
		}
	}
	for _, spi := range order {
		r.SAs = append(r.SAs, bySPI[spi])
	}
	return r
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func reassemble(fr []*Message, keys *KeyTable) *Message {
	sort.Slice(fr, func(i, j int) bool { return fr[i].Fragment[0] < fr[j].Fragment[0] })
	var all []byte
	var first byte
	for i, f := range fr {
		next, pt, err := keys.decrypt(f, f.raw)
		if err != nil {
			return nil
		}
		if i == 0 {
			first = next
		}
		all = append(all, pt...)
	}
	m := *fr[0]
	m.Notifies = map[uint16][]byte{}
	m.Decrypted = true
	m.Length = 0
	for _, f := range fr {
		m.Length += f.Length
	}
	walk(&m, first, all, nil, all)
	return &m
}
