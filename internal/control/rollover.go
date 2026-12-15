// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/ossl"
)

// CA rollover replaces the root CA without re-enrolling devices, in three
// steps, each of which waits for the devices to catch up:
//
//  1. start:   a new ML-DSA-87 CA is created and every netmap carries it as a
//     second trusted CA. Agents load it, so peers accept certificates
//     from either CA.
//  2. reissue: every device certificate is re-issued under the new CA for
//     the key the device already holds (like a renewal). Devices pick
//     their new certificate up through the long-poll.
//  3. finish:  the new CA becomes the only CA. Agents switch their pinned CA
//     to it: they accept a CA change only to the CA they were told about
//     in step 1, over the tunnel to the control node.
//
// The control server records which CA and certificate each device holds
// (seen.json, from the fingerprints in its long-polls), so `ca-rollover`
// shows who is behind, and finish refuses while devices would be locked out.

// Rollover is the state of a CA rollover in progress.
type Rollover struct {
	Started  time.Time `json:"started"`
	Reissued bool      `json:"reissued,omitempty"`
}

const (
	nextKey  = "ca-next.key"
	nextCA   = "ca-next.pem"
	nextCRL  = "crl-next.pem"
	seenFile = "seen.json"
)

// signingCA returns the CA key and certificate that issue certificates now.
func (s *State) signingCA() (key, cert string) {
	if s.Rollover != nil && s.Rollover.Reissued {
		return s.path(nextKey), s.path(nextCA)
	}
	return s.path("ca.key"), s.path("ca.pem")
}

// RolloverStart creates the new CA and starts distributing it.
func (s *State) RolloverStart() error {
	if err := s.checkCAKey(); err != nil {
		return err
	}
	return s.mutate(func() error {
		if s.Rollover != nil {
			return errors.New("a CA rollover is already in progress (pqmesh-control ca-rollover)")
		}
		key := s.path(nextKey)
		if err := s.ssl.GenMLDSA87(key); err != nil {
			return err
		}
		subj := fmt.Sprintf("/O=%s/CN=%s Root CA %s", s.Org, s.Org, time.Now().UTC().Format("2006-01-02"))
		if err := s.ssl.SelfSignCA(key, subj, 3650, s.path(nextCA)); err != nil {
			return err
		}
		if ossl.KeyEncrypted(s.path("ca.key")) { // keep the new key under the same passphrase
			tmp := key + ".enc"
			if err := s.ssl.EncryptKey(key, tmp, s.ssl.CAPassFile); err != nil {
				return err
			}
			if err := os.Rename(tmp, key); err != nil {
				return err
			}
		}
		s.Rollover = &Rollover{Started: time.Now().UTC()}
		return s.writeCRLLocked()
	})
}

// RolloverReissue re-issues every device certificate under the new CA.
func (s *State) RolloverReissue() error {
	if err := s.checkCAKey(); err != nil {
		return err
	}
	return s.mutate(func() error {
		if s.Rollover == nil {
			return errors.New("no CA rollover in progress: start one with --start")
		}
		if s.Rollover.Reissued {
			return errors.New("certificates were already re-issued; next: --finish")
		}
		s.Rollover.Reissued = true
		for _, name := range s.SortedNames() {
			if err := s.renewLocked(name); err != nil {
				return fmt.Errorf("re-issue %s: %w", name, err)
			}
		}
		return nil
	})
}

// RolloverFinish makes the new CA the only one. Unless force is set, it
// refuses while a device has not picked up the new CA or its new
// certificate: such a device could no longer authenticate to anyone and
// would have to be enrolled again.
func (s *State) RolloverFinish(force bool) ([]string, error) {
	var behind []string
	err := s.mutate(func() error {
		if s.Rollover == nil || !s.Rollover.Reissued {
			return errors.New("finish comes after --start and --reissue")
		}
		behind = nil
		for _, p := range s.RolloverProgress() {
			if !p.NewCert {
				behind = append(behind, p.Name)
			}
		}
		if len(behind) > 0 && !force {
			return fmt.Errorf("%d device(s) do not have their new certificate yet: %v (they are offline or behind; wait, or --force and enrol them again later)", len(behind), behind)
		}
		retired := s.path("retired")
		if err := os.MkdirAll(retired, 0o700); err != nil {
			return err
		}
		stamp := time.Now().UTC().Format("20060102T150405Z")
		for _, f := range []string{"ca.key", "ca.pem", "crl.pem"} {
			if err := os.Rename(s.path(f), filepath.Join(retired, stamp+"-"+f)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		for from, to := range map[string]string{nextKey: "ca.key", nextCA: "ca.pem", nextCRL: "crl.pem"} {
			if err := os.Rename(s.path(from), s.path(to)); err != nil {
				return err
			}
		}
		s.Rollover = nil
		return s.writeCRLLocked()
	})
	return behind, err
}

// DeviceProgress is one device's state in a rollover.
type DeviceProgress struct {
	Name      string    `json:"name"`
	TrustsNew bool      `json:"trusts_new_ca"` // its agent holds the new CA
	NewCert   bool      `json:"new_cert"`      // it holds its current certificate
	Seen      time.Time `json:"last_seen,omitempty"`
}

// SeenEntry is what the control server last saw of a device.
type SeenEntry struct {
	CA   string    `json:"ca"`   // SHA-384 of the CA the agent pins
	Next string    `json:"next"` // SHA-384 of the next CA it holds
	Cert string    `json:"cert"` // SHA-384 of its certificate
	At   time.Time `json:"at"`
}

func (s *State) loadSeen() map[string]SeenEntry {
	seen := map[string]SeenEntry{}
	if b, err := os.ReadFile(s.path(seenFile)); err == nil {
		_ = json.Unmarshal(b, &seen)
	}
	return seen
}

// RolloverProgress reports, per device, whether it holds the new CA and its
// current certificate (as last seen by the control server). The control
// node itself counts as up to date.
func (s *State) RolloverProgress() []DeviceProgress {
	seen := s.loadSeen()
	var nextHash string
	if b, err := os.ReadFile(s.path(nextCA)); err == nil {
		nextHash = netmap.PEMHash(string(b))
	}
	var out []DeviceProgress
	for _, name := range s.SortedNames() {
		e, ok := seen[name]
		p := DeviceProgress{Name: name, Seen: e.At}
		if name == s.Control {
			p.TrustsNew, p.NewCert = true, true
		} else if ok {
			p.TrustsNew = nextHash != "" && (e.Next == nextHash || e.CA == nextHash)
			p.NewCert = e.Cert == netmap.PEMHash(s.Nodes[name].CertPEM)
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// RecordSeen notes the fingerprints a device sent with its long-poll
// (written only when they change).
func (s *State) RecordSeen(name string, e SeenEntry) error {
	unlock, err := lockFile(s.path("seen.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	seen := s.loadSeen()
	if old, ok := seen[name]; ok && old.CA == e.CA && old.Next == e.Next && old.Cert == e.Cert && e.At.Sub(old.At) < time.Hour {
		return nil
	}
	seen[name] = e
	b, err := json.MarshalIndent(seen, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path(seenFile + ".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(seenFile))
}
