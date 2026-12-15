// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/bstinchcomb1/pqmesh/internal/cnsa2"
)

type csrASN1 struct {
	Info struct {
		Raw     asn1.RawContent
		Version int
		Subject asn1.RawValue
		SPKI    struct {
			Alg pkix.AlgorithmIdentifier
			Key asn1.BitString
		}
		Attrs asn1.RawValue `asn1:"optional,tag:0"`
	}
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

// checkCSR refuses anything but an ML-DSA-87 key signed with ML-DSA-87, so the
// CA can never issue a certificate outside the CNSA 2.0 profile. (The CSR's
// self-signature itself is verified by the FIPS provider when signing.)
func checkCSR(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if blk, _ := pem.Decode(b); blk != nil {
		if blk.Type != "CERTIFICATE REQUEST" && blk.Type != "NEW CERTIFICATE REQUEST" {
			return fmt.Errorf("%s: PEM type %q is not a certificate request", path, blk.Type)
		}
		b = blk.Bytes
	}
	var c csrASN1
	if rest, err := asn1.Unmarshal(b, &c); err != nil || len(rest) != 0 {
		return fmt.Errorf("%s: not a PKCS#10 certificate request", path)
	}
	if k := c.Info.SPKI.Alg.Algorithm.String(); k != cnsa2.OIDMLDSA87 {
		return fmt.Errorf("%s: public key algorithm %s is not ML-DSA-87 (%s); generate the key with `pqmeshd keygen`", path, k, cnsa2.OIDMLDSA87)
	}
	if s := c.SigAlg.Algorithm.String(); s != cnsa2.OIDMLDSA87 {
		return fmt.Errorf("%s: signature algorithm %s is not ML-DSA-87", path, s)
	}
	return nil
}
