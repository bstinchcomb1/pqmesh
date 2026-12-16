// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package join enrols a device with a join token, instead of carrying its
// certificate request to the control node and the issued bundle back.
//
// A token (pqmesh-control authkey --create) holds the control node's join
// address, the SHA-384 fingerprint of the mesh CA and a one-time ML-DSA-87
// private key (its 32-byte seed). The control node keeps only that key's
// public half. The device signs its request (name, CSR, time, nonce) with the
// token's key; the control node verifies the signature, consumes the key and
// issues the certificate. The device accepts the answer only if the CA
// matches the fingerprint in its token and its new certificate verifies
// against that CA and carries its own public key: a man in the middle can
// neither enrol a device of his own (no token key) nor plant another CA.
//
// The answer holds the device's certificate, the CA, the CRL and the control
// node; the rest of the netmap arrives through the tunnel. All signatures are
// made and checked in the OpenSSL FIPS provider.
package join

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// Path is the join endpoint on the control node's join listener.
const Path = "/v1/join"

// DefaultPort is the join listener's TCP port.
const DefaultPort = 7444

// MaxSkew is how far the device's clock may be from the control node's.
const MaxSkew = 10 * time.Minute

const tokenPrefix = "pqj1."

// Token is what a new device needs to join.
type Token struct {
	ID       []byte // 8 bytes: which join key
	Seed     []byte // 32 bytes: the join key's ML-DSA-87 private key seed
	CAHash   []byte // 48 bytes: SHA-384 of the mesh CA certificate (PEM)
	Endpoint string // host:port of the control node's join listener
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]+$`)

// String encodes the token: "pqj1." and base64url of the fields.
func (t Token) String() string {
	var b bytes.Buffer
	b.Write(t.ID)
	b.Write(t.Seed)
	b.Write(t.CAHash)
	b.WriteString(t.Endpoint)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b.Bytes())
}

// IDHex is the join key's ID as the control node lists it.
func (t Token) IDHex() string { return hex.EncodeToString(t.ID) }

// Parse decodes a token.
func Parse(s string) (Token, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, tokenPrefix) {
		return Token{}, errors.New("not a pqmesh join token (they start with " + tokenPrefix + ")")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, tokenPrefix))
	if err != nil || len(b) < 8+32+48+3 {
		return Token{}, errors.New("malformed join token (copied in full?)")
	}
	t := Token{ID: b[:8], Seed: b[8:40], CAHash: b[40:88], Endpoint: string(b[88:])}
	if err := checkEndpoint(t.Endpoint); err != nil {
		return Token{}, err
	}
	return t, nil
}

func checkEndpoint(e string) error {
	h, p, err := net.SplitHostPort(e)
	if err != nil || h == "" || !hostRE.MatchString(h) {
		return fmt.Errorf("join token: bad control address %q", e)
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("join token: bad port in %q", e)
	}
	return nil
}

// seedPrefix is the DER of an ML-DSA-87 PKCS#8 private key in the seed-only
// form (RFC 9881) up to the 32-byte seed: SEQUENCE { INTEGER 0, SEQUENCE {
// OID 2.16.840.1.101.3.4.3.19 }, OCTET STRING { [0] seed } }.
var seedPrefix = []byte{0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09,
	0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x04, 0x22, 0x80, 0x20}

// KeyPEM rebuilds the join key file (PKCS#8, seed-only) from its seed.
func KeyPEM(seed []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: append(append([]byte{}, seedPrefix...), seed...)})
}

// SeedFromPEM extracts the seed from a seed-only ML-DSA-87 key file.
func SeedFromPEM(p []byte) ([]byte, error) {
	blk, _ := pem.Decode(p)
	if blk == nil || len(blk.Bytes) != len(seedPrefix)+32 || !bytes.Equal(blk.Bytes[:len(seedPrefix)], seedPrefix) {
		return nil, errors.New("not a seed-only ML-DSA-87 private key")
	}
	return append([]byte{}, blk.Bytes[len(seedPrefix):]...), nil
}

// Request is what the device signs with the join key.
type Request struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	CSR   string `json:"csr"`
	Time  int64  `json:"time"`
	Nonce string `json:"nonce"`
}

// Envelope carries the request bytes exactly as signed, and the signature.
type Envelope struct {
	Request   []byte `json:"request"`
	Signature []byte `json:"signature"`
}

// Response is the control node's answer.
type Response struct {
	NetMap *netmap.NetMap `json:"netmap,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// Enroller is the control node's side of a join.
type Enroller interface {
	// JoinKey returns the public key (PEM) of join key id if it may be used now.
	JoinKey(id string) ([]byte, error)
	// Enrol uses join key id once and enrols the device; it returns the
	// device's first netmap.
	Enrol(id, name, csrPEM string) (*netmap.NetMap, error)
}

// Handler serves the join endpoint. It answers nothing else, reads at most
// 64 KiB, and limits attempts per source address.
func Handler(tool ossl.Tool, e Enroller, logf func(format string, a ...any)) http.Handler {
	lim := &limiter{per: map[string]*window{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != Path || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if !lim.allow(ip, time.Now()) {
			reply(w, http.StatusTooManyRequests, "too many join attempts from this address; wait a minute")
			return
		}
		var env Envelope
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&env); err != nil {
			reply(w, http.StatusBadRequest, "malformed request")
			return
		}
		var req Request
		if err := json.Unmarshal(env.Request, &req); err != nil {
			reply(w, http.StatusBadRequest, "malformed request")
			return
		}
		refuse := func(why string) {
			logf("join refused from %s (key %q, name %q): %s", ip, req.ID, req.Name, why)
			reply(w, http.StatusForbidden, "join refused: the token is unknown, used up, expired or revoked, or the request is not signed with it")
		}
		pub, err := e.JoinKey(req.ID)
		if err != nil {
			refuse(err.Error())
			return
		}
		if err := tool.VerifyMLDSA(pub, env.Request, env.Signature); err != nil {
			refuse("signature does not verify")
			return
		}
		if d := time.Since(time.Unix(req.Time, 0)); d > MaxSkew || d < -MaxSkew {
			logf("join refused from %s (key %s): clock off by %s", ip, req.ID, d.Round(time.Second))
			reply(w, http.StatusForbidden, "join refused: this device's clock is off by more than 10 minutes")
			return
		}
		m, err := e.Enrol(req.ID, req.Name, req.CSR)
		if err != nil {
			logf("join from %s (key %s, name %q) failed: %v", ip, req.ID, req.Name, err)
			reply(w, http.StatusBadRequest, err.Error())
			return
		}
		logf("joined: %s (%s) from %s with key %s", req.Name, m.Self.OverlayIP, ip, req.ID)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{NetMap: m})
	})
}

func reply(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(Response{Error: msg})
}

// NewLimiter returns a limiter of 10 attempts per address and 60 in all per
// minute (for the sign-in endpoints).
func NewLimiter() *Limiter { return &Limiter{l: &limiter{per: map[string]*window{}}} }

// Limiter wraps limiter for other packages.
type Limiter struct{ l *limiter }

// Allow counts one attempt from ip.
func (l *Limiter) Allow(ip string) bool { return l.l.allow(ip, time.Now()) }

// limiter: at most 10 attempts per source address and 60 in all per minute.
type limiter struct {
	mu  sync.Mutex
	all window
	per map[string]*window
}

type window struct {
	n     int
	start time.Time
}

func (w *window) take(now time.Time, max int) bool {
	if now.Sub(w.start) > time.Minute {
		w.n, w.start = 0, now
	}
	if w.n >= max {
		return false
	}
	w.n++
	return true
}

func (l *limiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.per) > 10000 {
		l.per = map[string]*window{}
	}
	w := l.per[ip]
	if w == nil {
		w = &window{start: now}
		l.per[ip] = w
	}
	return w.take(now, 10) && l.all.take(now, 60)
}

// Join enrols this device: it creates the node key in dir if there is none,
// sends a request signed with the token's key to the control node, checks
// the answer against the token, and writes dir/netmap.json.
func Join(ctx context.Context, tool ossl.Tool, tok Token, name, dir string) (*netmap.NetMap, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, csr := filepath.Join(dir, "node.key"), filepath.Join(dir, "node.csr")
	if _, err := os.Stat(key); os.IsNotExist(err) {
		if err := tool.GenMLDSA87(key); err != nil {
			return nil, err
		}
	}
	if err := tool.CSR(key, "/CN="+name, csr); err != nil {
		return nil, err
	}
	csrPEM, err := os.ReadFile(csr)
	if err != nil {
		return nil, err
	}
	nonce, err := tool.Random(16)
	if err != nil {
		return nil, err
	}
	rb, err := json.Marshal(Request{ID: tok.IDHex(), Name: name, CSR: string(csrPEM), Time: time.Now().Unix(), Nonce: hex.EncodeToString(nonce)})
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(dir, ".join-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	jk := filepath.Join(tmp, "join.key")
	if err := os.WriteFile(jk, KeyPEM(tok.Seed), 0o600); err != nil {
		return nil, err
	}
	sig, err := tool.SignMLDSA(jk, rb)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(jk)
	body, _ := json.Marshal(Envelope{Request: rb, Signature: sig})
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+tok.Endpoint+Path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	// direct: enrolment does not go through a proxy
	cl := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := cl.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the control node's join address %s (is TCP %s open?): %w", tok.Endpoint, portOf(tok.Endpoint), err)
	}
	defer resp.Body.Close()
	var res Response
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&res); err != nil {
		return nil, fmt.Errorf("join: unreadable answer from %s (HTTP %d)", tok.Endpoint, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || res.NetMap == nil {
		return nil, fmt.Errorf("join refused by the control node: %s", res.Error)
	}
	m := res.NetMap
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if got := netmap.PEMHash(m.CAPEM); got != hex.EncodeToString(tok.CAHash) {
		return nil, errors.New("join: the CA in the answer is not the one in the token; refusing it (someone may be intercepting the connection)")
	}
	if err := tool.VerifyCert([]byte(m.CAPEM), []byte(m.Self.CertPEM)); err != nil {
		return nil, fmt.Errorf("join: the issued certificate does not verify against the token's CA: %w", err)
	}
	mine, err := tool.PublicKey(key)
	if err != nil {
		return nil, err
	}
	theirs, _, err := tool.CertPublicKey([]byte(m.Self.CertPEM))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(bytes.TrimSpace(mine), bytes.TrimSpace(theirs)) {
		return nil, errors.New("join: the issued certificate is not for this device's key; refusing it")
	}
	if m.Self.Name != name {
		return nil, fmt.Errorf("join: enrolled as %q, asked for %q", m.Self.Name, name)
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "netmap.json"), append(b, '\n'), 0o600); err != nil {
		return nil, err
	}
	return m, nil
}

func portOf(e string) string {
	_, p, _ := net.SplitHostPort(e)
	return p
}

// DefaultName is the device name used when none is given: the computer's
// host name, lower-cased, as a DNS label (a-z, 0-9 and '-').
func DefaultName() string {
	h, _ := os.Hostname()
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(h) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	n := strings.Trim(b.String(), "-")
	if len(n) > 63 {
		n = strings.Trim(n[:63], "-")
	}
	if n == "" {
		n = "device"
	}
	return n
}
