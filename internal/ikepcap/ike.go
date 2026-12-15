// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package ikepcap

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// IKEv2 payload types used here.
const (
	plSA    = 33
	plKE    = 34
	plCERT  = 37
	plAUTH  = 39
	plNOTIF = 41
	plSK    = 46
	plSKF   = 53
)

// Transform is one IKEv2 transform (type, id, key length attribute).
type Transform struct {
	Type, ID uint16
	KeyLen   int
}

func (t Transform) String() string {
	if t.KeyLen > 0 {
		return fmt.Sprintf("%d:%d/%d", t.Type, t.ID, t.KeyLen)
	}
	return fmt.Sprintf("%d:%d", t.Type, t.ID)
}

// Proposal is one SA proposal.
type Proposal struct {
	Protocol   uint8
	Transforms []Transform
}

// Has reports whether a transform of type typ with id exists.
func (p Proposal) Has(typ, id uint16) bool {
	for _, t := range p.Transforms {
		if t.Type == typ && t.ID == id {
			return true
		}
	}
	return false
}

// OfType returns all transforms of a type.
func (p Proposal) OfType(typ uint16) []Transform {
	var r []Transform
	for _, t := range p.Transforms {
		if t.Type == typ {
			r = append(r, t)
		}
	}
	return r
}

// KE is a key exchange payload.
type KE struct {
	Group   uint16
	DataLen int
}

// Auth is an AUTH payload.
type Auth struct {
	Method uint8
	SigOID string // for method 14 (RFC 7427 digital signature)
	SigLen int
}

// Cert is a CERT payload.
type Cert struct {
	Encoding uint8
	KeyOID   string
	SigOID   string
	Subject  string
	Len      int
}

// Message is one decoded IKEv2 message.
type Message struct {
	Pkt          int
	Src, Dst     netip.AddrPort
	SPIi, SPIr   uint64
	Exchange     uint8
	Response     bool
	Initiator    bool
	MsgID        uint32
	Length       int
	Fragment     [2]uint16 // SKF number/total, zero if unfragmented
	Encrypted    bool
	Decrypted    bool
	Proposals    []Proposal
	KEs          []KE
	Notifies     map[uint16][]byte
	Auths        []Auth
	Certs        []Cert
	DecryptError string

	raw    []byte
	skNext byte
	skOff  int
	skType byte
}

// ParseIKE decodes an IKE message from a UDP payload (handles the 4500
// non-ESP marker). It returns ok=false for ESP-in-UDP and NAT keepalives.
func ParseIKE(p Packet) (*Message, bool) {
	b := p.Payload
	if p.Src.Port() != 500 && p.Dst.Port() != 500 {
		// Any other port pair is NAT-T (4500 or a custom port):
		// 4 zero bytes = non-ESP marker; otherwise it's ESP.
		if len(b) < 4 || binary.BigEndian.Uint32(b) != 0 {
			return nil, false
		}
		b = b[4:]
	}
	if len(b) < 28 || b[17] != 0x20 { // IKEv2 version byte
		return nil, false
	}
	m := &Message{Pkt: p.N, Src: p.Src, Dst: p.Dst,
		SPIi: binary.BigEndian.Uint64(b), SPIr: binary.BigEndian.Uint64(b[8:]),
		Exchange: b[18], Response: b[19]&0x20 != 0, Initiator: b[19]&0x08 != 0,
		MsgID: binary.BigEndian.Uint32(b[20:]), Length: int(binary.BigEndian.Uint32(b[24:])),
		Notifies: map[uint16][]byte{}}
	if m.Length > len(b) {
		return nil, false
	}
	m.raw = b[:m.Length]
	walk(m, b[16], b[28:m.Length], nil, m.raw)
	return m, true
}

// raw is the whole message, used for SK/SKF decryption.
func walk(m *Message, next byte, data []byte, keys *KeyTable, raw []byte) {
	off := 0
	for next != 0 && off+4 <= len(data) {
		cur := next
		next = data[off]
		l := int(binary.BigEndian.Uint16(data[off+2:]))
		if l < 4 || off+l > len(data) {
			return
		}
		body := data[off+4 : off+l]
		switch cur {
		case plSA:
			m.Proposals = append(m.Proposals, parseSA(body)...)
		case plKE:
			if len(body) >= 4 {
				m.KEs = append(m.KEs, KE{Group: binary.BigEndian.Uint16(body), DataLen: len(body) - 4})
			}
		case plNOTIF:
			if len(body) >= 4 {
				spi := int(body[1])
				if 4+spi <= len(body) {
					m.Notifies[binary.BigEndian.Uint16(body[2:])] = body[4+spi:]
				}
			}
		case plAUTH:
			m.Auths = append(m.Auths, parseAuth(body))
		case plCERT:
			m.Certs = append(m.Certs, parseCert(body))
		case plSK, plSKF:
			m.Encrypted = true
			if cur == plSKF && len(body) >= 4 {
				m.Fragment = [2]uint16{binary.BigEndian.Uint16(body), binary.BigEndian.Uint16(body[2:])}
			}
			m.skNext = next
			m.skOff = len(raw) - len(data) + off
			m.skType = cur
			return // SK/SKF is always the last payload
		}
		off += l
	}
}

func parseSA(b []byte) []Proposal {
	var ps []Proposal
	for off := 0; off+8 <= len(b); {
		pl := int(binary.BigEndian.Uint16(b[off+2:]))
		if pl < 8 || off+pl > len(b) {
			break
		}
		p := Proposal{Protocol: b[off+5]}
		spi := int(b[off+6])
		nt := int(b[off+7])
		t := off + 8 + spi
		for i := 0; i < nt && t+8 <= off+pl; i++ {
			tl := int(binary.BigEndian.Uint16(b[t+2:]))
			if tl < 8 || t+tl > off+pl {
				break
			}
			tr := Transform{Type: uint16(b[t+4]), ID: binary.BigEndian.Uint16(b[t+6:])}
			for a := t + 8; a+4 <= t+tl; {
				at := binary.BigEndian.Uint16(b[a:])
				if at&0x8000 != 0 { // TV
					if at&0x7fff == 14 {
						tr.KeyLen = int(binary.BigEndian.Uint16(b[a+2:]))
					}
					a += 4
				} else {
					a += 4 + int(binary.BigEndian.Uint16(b[a+2:]))
				}
			}
			p.Transforms = append(p.Transforms, tr)
			t += tl
		}
		ps = append(ps, p)
		off += pl
		if b[off-pl] == 0 { // last proposal
			break
		}
	}
	return ps
}

func parseAuth(b []byte) Auth {
	a := Auth{}
	if len(b) < 4 {
		return a
	}
	a.Method = b[0]
	d := b[4:]
	if a.Method == 14 && len(d) > 1 {
		l := int(d[0])
		if 1+l <= len(d) {
			var ai pkix.AlgorithmIdentifier
			if _, err := asn1.Unmarshal(d[1:1+l], &ai); err == nil {
				a.SigOID = ai.Algorithm.String()
			}
			a.SigLen = len(d) - 1 - l
		}
	}
	return a
}

type certASN1 struct {
	TBS    asn1.RawValue
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

type tbsASN1 struct {
	Version int `asn1:"optional,explicit,default:0,tag:0"`
	Serial  asn1.RawValue
	SigAlg  pkix.AlgorithmIdentifier
	Issuer  asn1.RawValue
	Valid   asn1.RawValue
	Subject asn1.RawValue
	SPKI    struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	Rest []asn1.RawValue `asn1:"optional"`
}

// CertOIDs extracts the subject public key and signature algorithm OIDs from
// a DER certificate without depending on Go's x509 algorithm support.
func CertOIDs(der []byte) (keyOID, sigOID, subject string, err error) {
	var c certASN1
	if _, err = asn1.Unmarshal(der, &c); err != nil {
		return
	}
	var t tbsASN1
	if _, err = asn1.Unmarshal(c.TBS.FullBytes, &t); err != nil {
		return
	}
	var rdn pkix.RDNSequence
	if _, e := asn1.Unmarshal(t.Subject.FullBytes, &rdn); e == nil {
		var n pkix.Name
		n.FillFromRDNSequence(&rdn)
		subject = n.String()
	}
	return t.SPKI.Alg.Algorithm.String(), c.SigAlg.Algorithm.String(), subject, nil
}

// CertNotAfter returns the certificate's notAfter time.
func CertNotAfter(der []byte) (time.Time, error) {
	var c certASN1
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return time.Time{}, err
	}
	var t tbsASN1
	if _, err := asn1.Unmarshal(c.TBS.FullBytes, &t); err != nil {
		return time.Time{}, err
	}
	var v struct{ NotBefore, NotAfter time.Time }
	if _, err := asn1.Unmarshal(t.Valid.FullBytes, &v); err != nil {
		return time.Time{}, err
	}
	return v.NotAfter, nil
}

func parseCert(b []byte) Cert {
	c := Cert{}
	if len(b) < 1 {
		return c
	}
	c.Encoding, c.Len = b[0], len(b)-1
	if c.Encoding == 4 {
		c.KeyOID, c.SigOID, c.Subject, _ = CertOIDs(b[1:])
	}
	return c
}

// KeyTable holds IKE SA keys exported by strongSwan's save-keys plugin
// (Wireshark ikev2_decryption_table format). With RFC 9370 there is one line
// per key derivation (after IKE_SA_INIT and after every IKE_INTERMEDIATE).
type KeyTable struct {
	entries map[[2]uint64][][2][]byte // SPIs -> list of (SK_ei, SK_er)
}

// LoadKeys parses an ikev2_decryption_table file.
func LoadKeys(path string) (*KeyTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	kt := &KeyTable{entries: map[[2]uint64][][2][]byte{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Split(sc.Text(), ",")
		if len(fs) < 5 || !strings.Contains(fs[4], "AES-GCM-256") {
			continue
		}
		var spi [2]uint64
		var ok = true
		for i := 0; i < 2; i++ {
			v, err := hex.DecodeString(fs[i])
			if err != nil || len(v) != 8 {
				ok = false
				break
			}
			spi[i] = binary.BigEndian.Uint64(v)
		}
		ei, e1 := hex.DecodeString(strings.TrimPrefix(fs[2], "0x"))
		er, e2 := hex.DecodeString(strings.TrimPrefix(fs[3], "0x"))
		if !ok || e1 != nil || e2 != nil {
			continue
		}
		kt.entries[spi] = append(kt.entries[spi], [2][]byte{ei, er})
	}
	return kt, sc.Err()
}

// decrypt tries every key generation for the SA (GCM authentication picks
// the right one) and returns the inner payload chain.
func (kt *KeyTable) decrypt(m *Message, raw []byte) (byte, []byte, error) {
	if kt == nil {
		return 0, nil, errors.New("no keys")
	}
	gens := kt.entries[[2]uint64{m.SPIi, m.SPIr}]
	if len(gens) == 0 {
		return 0, nil, errors.New("no keys for SPIs")
	}
	hdrLen := 4
	if m.skType == plSKF {
		hdrLen = 8
	}
	skLen := int(binary.BigEndian.Uint16(raw[m.skOff+2:]))
	end := m.skOff + skLen
	if end > len(raw) || m.skOff+hdrLen+8+16 > end {
		return 0, nil, errors.New("short SK payload")
	}
	aad := raw[:m.skOff+hdrLen]
	iv := raw[m.skOff+hdrLen : m.skOff+hdrLen+8]
	ct := raw[m.skOff+hdrLen+8 : end]
	// Sender's key: initiator-sent messages use SK_ei.
	idx := 1
	if m.Initiator {
		idx = 0
	}
	for i := len(gens) - 1; i >= 0; i-- {
		k := gens[i][idx]
		if len(k) != 36 {
			continue
		}
		blk, err := aes.NewCipher(k[:32])
		if err != nil {
			continue
		}
		g, err := cipher.NewGCM(blk)
		if err != nil {
			continue
		}
		nonce := append(append([]byte{}, k[32:]...), iv...)
		pt, err := g.Open(nil, nonce, ct, aad)
		if err != nil {
			continue
		}
		if len(pt) == 0 {
			return 0, nil, errors.New("empty plaintext")
		}
		pad := int(pt[len(pt)-1])
		if pad+1 > len(pt) {
			return 0, nil, errors.New("bad padding")
		}
		return m.skNext, pt[:len(pt)-1-pad], nil
	}
	return 0, nil, errors.New("no key generation authenticates this message")
}

// Exchange names for reports.
var ExchangeName = map[uint8]string{34: "IKE_SA_INIT", 35: "IKE_AUTH", 36: "CREATE_CHILD_SA",
	37: "INFORMATIONAL", 43: "IKE_INTERMEDIATE", 44: "IKE_FOLLOWUP_KE"}

// SortedNotifyTypes returns notify types in a message, sorted.
func (m *Message) SortedNotifyTypes() []int {
	var r []int
	for t := range m.Notifies {
		r = append(r, int(t))
	}
	sort.Ints(r)
	return r
}
