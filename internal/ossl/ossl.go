// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package ossl drives the `openssl` CLI configured to use ONLY the OpenSSL
// FIPS provider (plus the non-cryptographic base provider). pqmesh never does
// cryptography in Go: key generation, CSRs and certificate signing all happen
// inside the validated module, invoked through this package.
package ossl

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Tool locates the openssl binary and its FIPS-only configuration.
type Tool struct {
	Bin  string // e.g. /opt/pqmesh/openssl/bin/openssl
	Conf string // openssl.cnf that activates only fips+base
	// CAPassFile holds the passphrase of an encrypted CA key (EncryptKey);
	// empty when the CA key is not encrypted.
	CAPassFile string
}

// CAPass returns the -passin arguments for commands that read the CA key.
func (t Tool) CAPass() []string {
	if t.CAPassFile == "" {
		return nil
	}
	return []string{"-passin", "file:" + t.CAPassFile}
}

// MinPassphrase is the shortest CA key passphrase accepted.
const MinPassphrase = 16

// KeyEncrypted reports whether a PEM private key file is encrypted (PKCS#8).
func KeyEncrypted(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && bytes.Contains(b, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
}

// EncryptKey re-writes a private key as encrypted PKCS#8: AES-256-CBC under
// a PBKDF2-HMAC-SHA-512 key (600 000 iterations), all in the FIPS provider.
// The passphrase is the first line of passFile.
func (t Tool) EncryptKey(in, out, passFile string) error {
	b, err := os.ReadFile(passFile)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(bytes.SplitN(b, []byte("\n"), 2)[0])) < MinPassphrase {
		return fmt.Errorf("passphrase in %s is shorter than %d characters", passFile, MinPassphrase)
	}
	if _, err := t.Run(append([]string{"pkcs8", "-topk8", "-in", in, "-out", out, "-v2", "aes-256-cbc",
		"-v2prf", "hmacWithSHA512", "-iter", "600000", "-passout", "file:" + passFile}, fipsProps...)...); err != nil {
		return err
	}
	return os.Chmod(out, 0o600)
}

// DecryptKey writes an encrypted PKCS#8 key back in the clear.
func (t Tool) DecryptKey(in, out, passFile string) error {
	if _, err := t.Run(append([]string{"pkcs8", "-in", in, "-out", out, "-passin", "file:" + passFile}, fipsProps...)...); err != nil {
		return err
	}
	return os.Chmod(out, 0o600)
}

// Default returns the tool for a pqmesh install prefix (PQMESH_OPENSSL
// overrides it). PQMESH_CA_PASS_FILE names the CA key's passphrase file.
func Default() Tool {
	p, bin := os.Getenv("PQMESH_OPENSSL"), "openssl"
	if runtime.GOOS == "windows" {
		bin = "openssl.exe"
		if p == "" {
			p = `C:\pqmesh\openssl`
		}
	}
	if p == "" {
		p = "/opt/pqmesh/openssl"
	}
	return Tool{Bin: filepath.Join(p, "bin", bin), Conf: filepath.Join(p, "ssl", "openssl.cnf"),
		CAPassFile: os.Getenv("PQMESH_CA_PASS_FILE")}
}

// Run executes openssl with the FIPS config and returns stdout.
func (t Tool) Run(args ...string) (string, error) {
	cmd := exec.Command(t.Bin, args...)
	cmd.Env = append(os.Environ(), "OPENSSL_CONF="+t.Conf)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("openssl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// fipsProps forces every fetch to the FIPS provider even if a caller's config
// were to activate another provider.
var fipsProps = []string{"-propquery", "fips=yes"}

// GenMLDSA87 generates an ML-DSA-87 private key (PKCS#8 PEM, mode 0600).
// The key is stored in the 32-byte seed-only form (RFC 9881), which is what
// strongSwan's openssl plugin loads; the module re-expands it on use.
func (t Tool) GenMLDSA87(out string) error {
	args := []string{"genpkey", "-algorithm", "ML-DSA-87", "-provparam", "ml-dsa.output_formats=seed-only", "-out", out}
	if _, err := t.Run(append(args, fipsProps...)...); err != nil {
		return err
	}
	return os.Chmod(out, 0o600)
}

// CSR creates a PKCS#10 request signed with key.
func (t Tool) CSR(key, subject, out string) error {
	_, err := t.Run("req", "-new", "-key", key, "-subj", subject, "-out", out)
	return err
}

// SelfSignCA creates the mesh root CA certificate.
func (t Tool) SelfSignCA(key, subject string, days int, out string) error {
	_, err := t.Run("req", "-new", "-x509", "-key", key, "-subj", subject,
		"-days", fmt.Sprint(days), "-out", out,
		"-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
		"-addext", "keyUsage=critical,keyCertSign,cRLSign",
		"-addext", "subjectKeyIdentifier=hash")
	return err
}

// SignNode issues a node certificate from a CSR. The subject is forced (the
// CSR's requested subject is ignored) and SANs are set by the control server.
func (t Tool) SignNode(caKey, caCert, csr, subject string, sans []string, days int, out string) error {
	ext, err := nodeExt(sans)
	if err != nil {
		return err
	}
	defer os.Remove(ext)
	_, err = t.Run(append([]string{"x509", "-req", "-in", csr, "-CA", caCert, "-CAkey", caKey,
		"-subj", subject, "-days", fmt.Sprint(days), "-set_serial", "0x" + randHex(t),
		"-extfile", ext, "-out", out}, t.CAPass()...)...)
	return err
}

// RenewNode re-issues a node certificate for the public key in oldCertPEM
// (the node proved possession of it at enrolment), with a fresh serial and
// validity period. The node's private key is never needed.
func (t Tool) RenewNode(caKey, caCert, oldCertPEM, subject string, sans []string, days int, out string) error {
	dir, err := os.MkdirTemp("", "pqmesh-renew-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	old, pub := dir+"/old.pem", dir+"/pub.pem"
	if err := os.WriteFile(old, []byte(oldCertPEM), 0o600); err != nil {
		return err
	}
	if _, err := t.Run("x509", "-in", old, "-pubkey", "-noout", "-out", pub); err != nil {
		return err
	}
	ext, err := nodeExt(sans)
	if err != nil {
		return err
	}
	defer os.Remove(ext)
	_, err = t.Run(append([]string{"x509", "-new", "-force_pubkey", pub, "-CA", caCert, "-CAkey", caKey,
		"-subj", subject, "-days", fmt.Sprint(days), "-set_serial", "0x" + randHex(t),
		"-extfile", ext, "-out", out}, t.CAPass()...)...)
	return err
}

// nodeExt writes the X.509 extensions of a node certificate to a temp file.
func nodeExt(sans []string) (string, error) {
	ext, err := os.CreateTemp("", "pqmesh-ext-*.cnf")
	if err != nil {
		return "", err
	}
	fmt.Fprintf(ext, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"+
		"extendedKeyUsage=1.3.6.1.5.5.7.3.17\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
	if len(sans) > 0 {
		fmt.Fprintf(ext, "subjectAltName=%s\n", strings.Join(sans, ","))
	}
	return ext.Name(), ext.Close()
}

func randHex(t Tool) string {
	s, err := t.Run("rand", "-hex", "16")
	if err != nil {
		return "01"
	}
	return "7" + strings.TrimSpace(s)[1:] // positive, 128-bit, from the FIPS DRBG
}

// Provider describes one loaded OpenSSL provider.
type Provider struct {
	Name, Version, Status string
}

// Providers lists providers the FIPS config actually activates.
func (t Tool) Providers() ([]Provider, error) {
	out, err := t.Run("list", "-providers", "-verbose")
	if err != nil {
		return nil, err
	}
	var ps []Provider
	var cur *Provider
	for _, ln := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(ln, "  ") && !strings.HasPrefix(ln, "    "):
			ps = append(ps, Provider{Name: strings.TrimSpace(ln)})
			cur = &ps[len(ps)-1]
		case cur != nil && strings.HasPrefix(ln, "    version:"):
			cur.Version = strings.TrimSpace(strings.SplitN(ln, ":", 2)[1])
		case cur != nil && strings.HasPrefix(ln, "    status:"):
			cur.Status = strings.TrimSpace(strings.SplitN(ln, ":", 2)[1])
		}
	}
	return ps, nil
}

// Digest hashes data in the FIPS provider. alg: sha256, sha384 or sha512.
func (t Tool) Digest(alg string, data []byte) ([]byte, error) {
	switch alg {
	case "sha256", "sha384", "sha512":
	default:
		return nil, fmt.Errorf("digest %q not allowed", alg)
	}
	cmd := exec.Command(t.Bin, append([]string{"dgst", "-" + alg, "-binary"}, fipsProps...)...)
	cmd.Env = append(os.Environ(), "OPENSSL_CONF="+t.Conf)
	cmd.Stdin = bytes.NewReader(data)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("openssl dgst: %v: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// Random returns n bytes from the FIPS provider's DRBG.
func (t Tool) Random(n int) ([]byte, error) {
	out, err := t.Run("rand", "-hex", fmt.Sprint(n))
	if err != nil {
		return nil, err
	}
	b := make([]byte, n)
	_, err = fmt.Sscanf(strings.TrimSpace(out), "%x", &b)
	if err != nil || len(b) != n {
		return nil, fmt.Errorf("openssl rand: bad output")
	}
	return b, nil
}

// SigAlg names a signature scheme for Verify.
type SigAlg struct {
	Digest string // sha256, sha384, sha512
	PSS    bool   // RSA-PSS (salt length = digest length) instead of PKCS#1 v1.5
}

// Verify checks a signature over data with a public key (PEM SPKI), in the
// FIPS provider. ECDSA signatures must be DER-encoded. It returns nil only
// for a valid signature.
func (t Tool) Verify(pubPEM []byte, alg SigAlg, data, sig []byte) error {
	switch alg.Digest {
	case "sha256", "sha384", "sha512":
	default:
		return fmt.Errorf("digest %q not allowed", alg.Digest)
	}
	dir, err := os.MkdirTemp("", "pqmesh-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	pub, sg, msg := dir+"/pub.pem", dir+"/sig.bin", dir+"/data.bin"
	for f, b := range map[string][]byte{pub: pubPEM, sg: sig, msg: data} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			return err
		}
	}
	args := []string{"dgst", "-" + alg.Digest, "-verify", pub, "-signature", sg}
	if alg.PSS {
		args = append(args, "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest")
	}
	args = append(append(args, fipsProps...), msg)
	out, err := t.Run(args...)
	if err != nil || !strings.Contains(out, "Verified OK") {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}

// CertPublicKey returns a certificate's public key as PEM, and its subject.
func (t Tool) CertPublicKey(certPEM []byte) (pubPEM []byte, subject string, err error) {
	dir, err := os.MkdirTemp("", "pqmesh-cert-*")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(dir+"/c.pem", certPEM, 0o600); err != nil {
		return nil, "", err
	}
	out, err := t.Run("x509", "-in", dir+"/c.pem", "-noout", "-pubkey", "-subject")
	if err != nil {
		return nil, "", err
	}
	b := strings.Index(out, "-----BEGIN PUBLIC KEY-----")
	e := strings.Index(out, "-----END PUBLIC KEY-----")
	if b < 0 || e < b {
		return nil, "", fmt.Errorf("no public key in certificate")
	}
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "subject=") {
			subject = strings.TrimSpace(strings.TrimPrefix(ln, "subject="))
		}
	}
	return []byte(out[b:e+len("-----END PUBLIC KEY-----")] + "\n"), subject, nil
}

// PublicKey returns the public key of a private key file (PEM SPKI).
func (t Tool) PublicKey(keyPath string) ([]byte, error) {
	out, err := t.Run("pkey", "-in", keyPath, "-pubout")
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// SignMLDSA signs data (the whole message, "pure" ML-DSA) with an ML-DSA
// private key file, in the FIPS provider.
func (t Tool) SignMLDSA(keyPath string, data []byte) ([]byte, error) {
	dir, err := os.MkdirTemp("", "pqmesh-sign-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	msg, sig := dir+"/data.bin", dir+"/sig.bin"
	if err := os.WriteFile(msg, data, 0o600); err != nil {
		return nil, err
	}
	if _, err := t.Run(append([]string{"pkeyutl", "-sign", "-inkey", keyPath, "-rawin", "-in", msg, "-out", sig}, fipsProps...)...); err != nil {
		return nil, err
	}
	return os.ReadFile(sig)
}

// VerifyMLDSA checks a pure ML-DSA signature over data with a public key
// (PEM SPKI), in the FIPS provider. It returns nil only for a valid signature.
func (t Tool) VerifyMLDSA(pubPEM, data, sig []byte) error {
	dir, err := os.MkdirTemp("", "pqmesh-verify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	pub, sg, msg := dir+"/pub.pem", dir+"/sig.bin", dir+"/data.bin"
	for f, b := range map[string][]byte{pub: pubPEM, sg: sig, msg: data} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			return err
		}
	}
	out, err := t.Run(append([]string{"pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", msg, "-sigfile", sg}, fipsProps...)...)
	if err != nil || !strings.Contains(out, "Signature Verified Successfully") {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}

// VerifyCert checks that certPEM is signed by the CA certificate caPEM and
// valid now (openssl verify, in the FIPS provider).
func (t Tool) VerifyCert(caPEM, certPEM []byte) error {
	dir, err := os.MkdirTemp("", "pqmesh-vcert-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ca, c := dir+"/ca.pem", dir+"/c.pem"
	if err := os.WriteFile(ca, caPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(c, certPEM, 0o600); err != nil {
		return err
	}
	out, err := t.Run("verify", "-x509_strict", "-CAfile", ca, c)
	if err != nil || !strings.Contains(out, ": OK") {
		return fmt.Errorf("certificate does not verify against the CA: %v", err)
	}
	return nil
}

// CSRPublicKey returns the public key of a certificate request (PEM) after
// checking the request's self-signature.
func (t Tool) CSRPublicKey(csrPEM []byte) ([]byte, error) {
	dir, err := os.MkdirTemp("", "pqmesh-csr-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(dir+"/r.pem", csrPEM, 0o600); err != nil {
		return nil, err
	}
	out, err := t.Run("req", "-in", dir+"/r.pem", "-noout", "-verify", "-pubkey")
	if err != nil {
		return nil, fmt.Errorf("certificate request: %v", err)
	}
	b := strings.Index(out, "-----BEGIN PUBLIC KEY-----")
	e := strings.Index(out, "-----END PUBLIC KEY-----")
	if b < 0 || e < b {
		return nil, fmt.Errorf("no public key in the certificate request")
	}
	return []byte(out[b:e+len("-----END PUBLIC KEY-----")] + "\n"), nil
}
