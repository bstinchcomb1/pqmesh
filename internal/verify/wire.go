// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package verify

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
	"github.com/bstinchcomb1/pqmesh/internal/ikepcap"
)

func spi(s uint64) string { return fmt.Sprintf("%016x", s) }

// CheckWire analyses a packet capture independently of the daemons.
func CheckWire(r *Report, pcap, keyFile string, overlay netip.Prefix) {
	const L = "wire"
	pkts, err := ikepcap.ReadPcap(pcap)
	if err != nil {
		r.add(L, "capture", Fail, "%v", err)
		return
	}
	var keys *ikepcap.KeyTable
	if keyFile != "" {
		if keys, err = ikepcap.LoadKeys(keyFile); err != nil {
			r.add(L, "ike-keys", Warn, "cannot load %s: %v (encrypted payloads not inspected)", keyFile, err)
			keys = nil
		}
	}
	rep := ikepcap.Analyze(pkts, keys, overlay)
	r.add(L, "capture", Info, "%s: %d packets, %d IKE messages (%d decrypted), %d IKE SAs, %d ESP SPIs",
		pcap, rep.Packets, rep.IKEMessages, rep.Decrypted, len(rep.SAs), len(rep.ESPBySPI))
	if rep.IKEMessages == 0 {
		r.add(L, "ike", Fail, "no IKEv2 messages in capture")
		return
	}

	for _, sa := range rep.SAs {
		id := "ike " + spi(sa.SPIi)
		var probs, notes []string

		// IKE_SA_INIT: what was offered and what was selected.
		inits := sa.Exchanges(cnsa2.ExchIKESAInit)
		var req, resp *ikepcap.Message
		for _, m := range inits {
			if m.Response && len(m.Proposals) > 0 {
				resp = m
			} else if !m.Response && len(m.Proposals) > 0 {
				req = m
			}
		}
		if req == nil && resp == nil {
			// rekeyed/reauthenticated SA seen without its IKE_SA_INIT (capture started late)
			r.add(L, id, Info, "IKE_SA_INIT not in capture: skipped")
			continue
		}
		if resp == nil {
			// Unanswered offer (peer unreachable, retransmits): only the
			// initiator's proposals can be judged.
			st, d := Info, "unanswered IKE_SA_INIT; every offered proposal was CNSA 2.0"
			for _, p := range req.Proposals {
				if pr := cnsaProposalProblems(p); len(pr) > 0 {
					st, d = Fail, "initiator OFFERED non-CNSA proposal: "+strings.Join(pr, ",")
				}
			}
			r.add(L, id, st, "%s", d)
			continue
		}
		if req != nil {
			for _, p := range req.Proposals {
				if pr := cnsaProposalProblems(p); len(pr) > 0 {
					probs = append(probs, "initiator OFFERED non-CNSA proposal: "+strings.Join(pr, ","))
				}
			}
			if req.Length > 1280 {
				probs = append(probs, fmt.Sprintf("IKE_SA_INIT request %d bytes > 1280 (would need IP fragmentation)", req.Length))
			}
		}
		if resp != nil {
			if pr := cnsaProposalProblems(resp.Proposals[0]); len(pr) > 0 {
				probs = append(probs, "selected proposal: "+strings.Join(pr, ","))
			} else {
				notes = append(notes, "selected ENCR_AES_GCM_16/256 PRF_HMAC_SHA2_"+prfName(resp.Proposals[0])+" KE ECP_384 ADDKE1 ML-KEM-1024(37)")
			}
			for _, k := range resp.KEs {
				if !(k.Group == cnsa2.KEECP384 || k.Group == cnsa2.KEMODP3072 || k.Group == cnsa2.KEMODP4096) {
					probs = append(probs, fmt.Sprintf("IKE_SA_INIT KE group %d", k.Group))
				}
			}
			for _, m := range []*ikepcap.Message{req, resp} {
				if m == nil {
					continue
				}
				who := "initiator"
				if m.Response {
					who = "responder"
				}
				if _, ok := m.Notifies[cnsa2.NotifyFragmentationSupported]; !ok {
					probs = append(probs, who+" lacks IKEV2_FRAGMENTATION_SUPPORTED")
				}
				if _, ok := m.Notifies[cnsa2.NotifyIntermediateSupported]; !ok {
					probs = append(probs, who+" lacks INTERMEDIATE_EXCHANGE_SUPPORTED")
				}
				if h, ok := m.Notifies[cnsa2.NotifySignatureHashAlgs]; !ok || !hasHash(h, cnsa2.HashIdentity) {
					probs = append(probs, who+" SIGNATURE_HASH_ALGORITHMS lacks Identity(5)")
				}
			}
		}

		// IKE_INTERMEDIATE must exist and (if decrypted) carry ML-KEM-1024.
		inter := sa.Exchanges(cnsa2.ExchIKEIntermediate)
		if len(inter) == 0 {
			if len(sa.Exchanges(cnsa2.ExchIKEAuth)) == 0 && len(sa.Exchanges(cnsa2.ExchCreateChildSA)) == 0 {
				// Answered, then dropped before authenticating (both ends
				// dialled at once, as two hole-punched peers can): it never
				// carried anything. Its offers were checked above.
				if len(probs) == 0 {
					r.add(L, id, Info, "IKE_SA_INIT answered, then abandoned before IKE_AUTH (protected nothing); its proposals were CNSA 2.0")
					continue
				}
			} else {
				probs = append(probs, "no IKE_INTERMEDIATE exchange (ML-KEM-1024 not performed)")
			}
		}
		mlkem := 0
		for _, m := range inter {
			for _, k := range m.KEs {
				if k.Group == cnsa2.KEMLKEM1024 && k.DataLen == 1568 {
					mlkem++
				} else {
					probs = append(probs, fmt.Sprintf("IKE_INTERMEDIATE KE group %d len %d", k.Group, k.DataLen))
				}
			}
		}
		if mlkem > 0 {
			notes = append(notes, fmt.Sprintf("IKE_INTERMEDIATE KE ML-KEM-1024 x%d (1568-byte ek/ct)", mlkem))
		}

		// IKE_AUTH: AUTH method and certificates.
		auths, certs := 0, 0
		for _, m := range sa.Exchanges(cnsa2.ExchIKEAuth) {
			for _, a := range m.Auths {
				if a.Method == 14 && a.SigOID == cnsa2.OIDMLDSA87 && a.SigLen == 4627 {
					auths++
				} else {
					probs = append(probs, fmt.Sprintf("AUTH method %d sig %s len %d", a.Method, a.SigOID, a.SigLen))
				}
			}
			for _, c := range m.Certs {
				if c.Encoding == 4 && c.KeyOID == cnsa2.OIDMLDSA87 && c.SigOID == cnsa2.OIDMLDSA87 {
					certs++
				} else {
					probs = append(probs, fmt.Sprintf("CERT enc %d key %s sig %s", c.Encoding, c.KeyOID, c.SigOID))
				}
			}
		}
		if auths > 0 {
			notes = append(notes, fmt.Sprintf("AUTH ML-DSA-87 (RFC 7427) x%d, CERT ML-DSA-87 x%d", auths, certs))
		}
		// Rekeys / reauth.
		for _, m := range sa.Exchanges(cnsa2.ExchCreateChildSA) {
			for _, k := range m.KEs {
				if k.Group != cnsa2.KEMLKEM1024 {
					probs = append(probs, fmt.Sprintf("CREATE_CHILD_SA KE group %d", k.Group))
				}
			}
		}
		decrypted := 0
		for _, m := range sa.Messages {
			if m.Decrypted {
				decrypted++
			}
		}
		if keys == nil || decrypted == 0 {
			notes = append(notes, "encrypted payloads not inspected (no key table)")
		}
		st := Pass
		if len(probs) > 0 {
			st = Fail
		}
		d := strings.Join(notes, "; ")
		if len(probs) > 0 {
			d = strings.Join(probs, "; ")
		}
		r.add(L, id, st, "%s", d)
	}

	if rep.IPFragments > 0 {
		r.add(L, "ip-fragmentation", Fail, "%d IP fragments seen (IKE must use RFC 7383 fragmentation)", rep.IPFragments)
	} else {
		r.add(L, "ip-fragmentation", Pass, "no IP fragments (large ML-KEM/ML-DSA payloads used RFC 7383 IKE fragments)")
	}
	if len(rep.Plaintext) > 0 {
		r.add(L, "plaintext-overlay", Fail, "%d packets with overlay addresses in the clear (first: #%d)", len(rep.Plaintext), rep.Plaintext[0])
	} else {
		r.add(L, "plaintext-overlay", Pass, "no packet with an overlay (%s) address appeared unencrypted", overlay)
	}
	var spis []string
	for s, n := range rep.ESPBySPI {
		spis = append(spis, fmt.Sprintf("%08x:%d", s, n))
	}
	sort.Strings(spis)
	if len(spis) > 0 {
		r.add(L, "esp", Pass, "ESP traffic on %d SPIs", len(spis))
	} else {
		r.add(L, "esp", Warn, "no ESP packets captured")
	}
}

func cnsaProposalProblems(p ikepcap.Proposal) []string {
	var pr []string
	enc := p.OfType(cnsa2.TransformENCR)
	if len(enc) == 0 {
		pr = append(pr, "no ENCR")
	}
	for _, t := range enc {
		if t.ID != cnsa2.EncrAESGCM16 || t.KeyLen != 256 {
			pr = append(pr, "ENCR "+t.String())
		}
	}
	for _, t := range p.OfType(cnsa2.TransformINTEG) {
		if t.ID != 0 {
			pr = append(pr, "INTEG "+t.String())
		}
	}
	prf := p.OfType(cnsa2.TransformPRF)
	if len(prf) == 0 {
		pr = append(pr, "no PRF")
	}
	for _, t := range prf {
		if t.ID != cnsa2.PRFSHA2_384 && t.ID != cnsa2.PRFSHA2_512 {
			pr = append(pr, "PRF "+t.String())
		}
	}
	for _, t := range p.OfType(cnsa2.TransformKE) {
		if t.ID != cnsa2.KEECP384 && t.ID != cnsa2.KEMODP3072 && t.ID != cnsa2.KEMODP4096 {
			pr = append(pr, "KE "+t.String())
		}
	}
	add := p.OfType(cnsa2.TransformADDKE1)
	if len(add) != 1 || add[0].ID != cnsa2.KEMLKEM1024 {
		pr = append(pr, "ADDKE1 must be exactly ML-KEM-1024")
	}
	for t := uint16(cnsa2.TransformADDKE1 + 1); t <= 12; t++ {
		for _, x := range p.OfType(t) {
			if x.ID != 0 {
				pr = append(pr, fmt.Sprintf("ADDKE%d %d", t-5, x.ID))
			}
		}
	}
	return pr
}

func prfName(p ikepcap.Proposal) string {
	for _, t := range p.OfType(cnsa2.TransformPRF) {
		if t.ID == cnsa2.PRFSHA2_512 {
			return "512"
		}
	}
	return "384"
}

func hasHash(b []byte, h uint16) bool {
	for i := 0; i+1 < len(b); i += 2 {
		if uint16(b[i])<<8|uint16(b[i+1]) == h {
			return true
		}
	}
	return false
}
