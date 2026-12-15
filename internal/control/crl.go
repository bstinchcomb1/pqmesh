// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// Certificate revocation. Every certificate the CA issues is recorded; when a
// device is removed (or an operator revokes a certificate), its serials go on
// a CRL signed by the CA in the FIPS provider. The CRL travels in every
// netmap, each agent loads it into charon, and charon's revocation plugin
// refuses a revoked certificate during IKE_AUTH. Peers already drop a
// removed device's connection; the CRL also covers a peer that has not
// caught up yet and any other place the CA is trusted.

// IssuedCert records a certificate the CA issued.
type IssuedCert struct {
	Name     string    `json:"name"`
	Serial   string    `json:"serial"` // upper-case hex, no leading zeros
	NotAfter time.Time `json:"not_after"`
}

// CRLDays is the validity of each CRL; serve re-issues it well before then.
const CRLDays = 30

// CRLRefresh is how old a CRL may get before serve re-issues it.
const CRLRefresh = 7 * 24 * time.Hour

// Revocation reasons accepted by `revoke` (RFC 5280 names).
var crlReasons = map[string]bool{"unspecified": true, "keyCompromise": true, "affiliationChanged": true,
	"superseded": true, "cessationOfOperation": true}

var serialRE = regexp.MustCompile(`^[0-9A-F]{1,40}$`)

// NormSerial upper-cases a hex serial and strips separators and leading zeros.
func NormSerial(s string) (string, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "0X")
	s = strings.NewReplacer(":", "", " ", "").Replace(s)
	s = strings.TrimLeft(s, "0")
	if s == "" {
		s = "0"
	}
	if !serialRE.MatchString(s) {
		return "", fmt.Errorf("invalid certificate serial %q (hex)", s)
	}
	return s, nil
}

func certInfo(certPEM string) (serial string, notAfter time.Time, err error) {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return "", time.Time{}, errors.New("no certificate PEM")
	}
	c, err := x509.ParseCertificate(b.Bytes) // parsing only; no cryptography in Go
	if err != nil {
		return "", time.Time{}, err
	}
	serial, err = NormSerial(c.SerialNumber.Text(16))
	return serial, c.NotAfter.UTC(), err
}

// recordIssued notes a certificate the CA just issued.
func (s *State) recordIssued(name, certPEM string) error {
	serial, na, err := certInfo(certPEM)
	if err != nil {
		return err
	}
	s.Issued = append(s.Issued, IssuedCert{Name: name, Serial: serial, NotAfter: na})
	return nil
}

// liveSerials returns the unexpired certificates issued to name, the current
// one included even if the history predates recording.
func (s *State) liveSerials(name string) []IssuedCert {
	now := time.Now()
	seen := map[string]bool{}
	var out []IssuedCert
	for _, c := range s.Issued {
		if c.Name == name && c.NotAfter.After(now) && !seen[c.Serial] {
			seen[c.Serial] = true
			out = append(out, c)
		}
	}
	if n, ok := s.Nodes[name]; ok {
		if serial, na, err := certInfo(n.CertPEM); err == nil && !seen[serial] {
			out = append(out, IssuedCert{Name: name, Serial: serial, NotAfter: na})
		}
	}
	return out
}

// revokeLocked puts certificates on the CRL (inside mutate).
func (s *State) revokeLocked(name, subject, reason string, certs []IssuedCert) {
	now := time.Now().UTC()
	for _, c := range certs {
		if s.isRevoked(c.Serial) {
			continue
		}
		s.Revoked = append(s.Revoked, Revocation{Name: name, Subject: subject, At: now,
			Serial: c.Serial, NotAfter: c.NotAfter, Reason: reason})
	}
}

func (s *State) isRevoked(serial string) bool {
	for _, r := range s.Revoked {
		if r.Serial == serial {
			return true
		}
	}
	return false
}

// RevokeSerial revokes one certificate by serial. The current certificate of
// an enrolled device can't be revoked this way: remove the device (and enrol
// it again with a new key) instead, so it isn't left with a certificate that
// no peer accepts.
func (s *State) RevokeSerial(serial, reason string) (string, error) {
	serial, err := NormSerial(serial)
	if err != nil {
		return "", err
	}
	if reason == "" {
		reason = "unspecified"
	}
	if !crlReasons[reason] {
		return "", fmt.Errorf("unknown reason %q (keyCompromise, affiliationChanged, superseded, cessationOfOperation, unspecified)", reason)
	}
	var name string
	err = s.mutate(func() error {
		var found *IssuedCert
		for i := range s.Issued {
			if s.Issued[i].Serial == serial {
				found = &s.Issued[i]
			}
		}
		if found == nil {
			return fmt.Errorf("no certificate with serial %s was issued by this CA", serial)
		}
		if s.isRevoked(serial) {
			return fmt.Errorf("serial %s is already revoked", serial)
		}
		if n, ok := s.Nodes[found.Name]; ok {
			if cur, _, err := certInfo(n.CertPEM); err == nil && cur == serial {
				return fmt.Errorf("serial %s is %s's current certificate: use 'pqmesh-control remove --name %s' and enrol it again", serial, found.Name, found.Name)
			}
		}
		name = found.Name
		s.revokeLocked(found.Name, s.Subject(found.Name), reason, []IssuedCert{*found})
		return s.writeCRLLocked()
	})
	return name, err
}

// writeCRLLocked issues a new CRL for the unexpired revoked certificates,
// signed with the CA key in the FIPS provider (openssl ca -gencrl).
func (s *State) writeCRLLocked() error {
	if err := s.checkCAKey(); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "pqmesh-crl-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var idx strings.Builder
	now := time.Now()
	revoked := append([]Revocation{}, s.Revoked...)
	sort.Slice(revoked, func(i, j int) bool { return revoked[i].At.Before(revoked[j].At) })
	for _, r := range revoked {
		if r.Serial == "" || r.NotAfter.Before(now) { // expired certificates leave the CRL (RFC 5280)
			continue
		}
		reason := r.Reason
		if reason == "" {
			reason = "cessationOfOperation"
		}
		serial := r.Serial
		if len(serial)%2 == 1 {
			serial = "0" + serial
		}
		fmt.Fprintf(&idx, "R\t%s\t%s,%s\t%s\tunknown\t/CN=%s\n",
			r.NotAfter.UTC().Format("060102150405Z"), r.At.UTC().Format("060102150405Z"), reason, serial, r.Name)
	}
	s.CRLNumber++
	if err := s.gencrl(dir, idx.String(), s.path("ca.key"), s.path("ca.pem"), "crl.pem"); err != nil {
		return err
	}
	if s.Rollover != nil { // the same list, signed by the new CA too
		return s.gencrl(dir, idx.String(), s.path(nextKey), s.path(nextCA), nextCRL)
	}
	return nil
}

func (s *State) gencrl(dir, index, key, cert, out string) error {
	files := map[string]string{
		"index.txt": index,
		"crlnumber": fmt.Sprintf("%04X\n", s.CRLNumber),
		"ca.cnf": fmt.Sprintf("[ca]\ndefault_ca = mesh\n[mesh]\ndatabase = %[1]s/index.txt\ncrlnumber = %[1]s/crlnumber\n"+
			"default_crl_days = %[2]d\ncrl_extensions = crlext\n[crlext]\nauthorityKeyIdentifier = keyid\n", dir, CRLDays),
	}
	for f, c := range files {
		if err := os.WriteFile(dir+"/"+f, []byte(c), 0o600); err != nil {
			return err
		}
	}
	tmp := s.path(out + ".tmp")
	if _, err := s.ssl.Run(append([]string{"ca", "-gencrl", "-config", dir + "/ca.cnf", "-keyfile", key,
		"-cert", cert, "-out", tmp}, s.ssl.CAPass()...)...); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(out))
}

// CRLDue reports whether the CRL is missing or older than CRLRefresh.
func (s *State) CRLDue() bool {
	fi, err := os.Stat(s.path("crl.pem"))
	return err != nil || time.Since(fi.ModTime()) > CRLRefresh
}

// RefreshCRL re-issues the CRL (also bumps the netmap version so agents get it).
func (s *State) RefreshCRL() error {
	return s.mutate(s.writeCRLLocked)
}

// CRLPEM returns the current CRL ("" if there is none yet).
func (s *State) CRLPEM() string {
	b, err := os.ReadFile(s.path("crl.pem"))
	if err != nil {
		return ""
	}
	return string(b)
}

// checkCAKey fails early, with a useful message, when the CA key is
// encrypted and no passphrase file was given.
func (s *State) checkCAKey() error {
	if ossl.KeyEncrypted(s.path("ca.key")) && s.ssl.CAPassFile == "" {
		return errors.New("the CA key is encrypted: set PQMESH_CA_PASS_FILE to its passphrase file (see pqmesh-control help ca-key)")
	}
	return nil
}

// EncryptCAKey encrypts the CA key at rest (or decrypts it, decrypt=true).
func (s *State) EncryptCAKey(passFile string, decrypt bool) error {
	unlock, err := lockFile(s.path("state.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	key, tmp := s.path("ca.key"), s.path("ca.key.new")
	enc := ossl.KeyEncrypted(key)
	switch {
	case decrypt && !enc:
		return errors.New("the CA key is not encrypted")
	case !decrypt && enc:
		return errors.New("the CA key is already encrypted")
	case decrypt:
		err = s.ssl.DecryptKey(key, tmp, passFile)
	default:
		err = s.ssl.EncryptKey(key, tmp, passFile)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, key)
}
