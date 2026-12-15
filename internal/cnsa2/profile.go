// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package cnsa2 is the single source of truth for the cryptographic profile
// pqmesh enforces. The config renderer and the verifier both import it, so
// what we configure and what we verify can never drift apart.
//
// Profile basis:
//   - NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512)
//   - draft-guthrie-cnsa2-ipsec-profile-04 (CNSA 2.0 profile for IPsec):
//     IKE_SA_INIT uses a CNSA 1.0 KE (P-384) because pure ML-KEM-1024 would
//     need IP fragmentation; ML-KEM-1024 is mandatory as ADDKE1 in
//     IKE_INTERMEDIATE (RFC 9242 + RFC 9370). ML-DSA-87 is the only
//     acceptable peer authentication.
//   - draft-ietf-ipsecme-ikev2-mlkem (ML-KEM in IKEv2, IANA KE IDs 35-37)
//   - draft-ietf-ipsecme-ikev2-pqc-auth (ML-DSA via RFC 7427, Identity hash)
package cnsa2

// strongSwan proposal strings (swanctl/VICI syntax).
const (
	// IKE SA: AES-256-GCM-16, PRF HMAC-SHA2-384, ECP-384 in IKE_SA_INIT,
	// ML-KEM-1024 as additional key exchange 1 in IKE_INTERMEDIATE.
	IKEProposal = "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024"
	// Alternative allowed by the profile (SHA-512 PRF).
	IKEProposalSHA512 = "aes256gcm16-prfsha512-ecp384-ke1_mlkem1024"
	// ESP: AES-256-GCM-16, no separate integrity. PFS on CREATE_CHILD_SA
	// rekeys uses ML-KEM-1024 directly (CREATE_CHILD_SA is encrypted and
	// can be fragmented, so the 1568-byte KE fits).
	ESPProposal = "aes256gcm16-mlkem1024"
	// Remote auth constraint: ML-DSA-87 with the Identity "hash" (RFC 8420
	// value 5) for every certificate in the trust chain.
	AuthConstraint = "mldsa87-identity"
)

// IKEProposals / ESPProposals are the exact lists pqmesh configures.
var (
	IKEProposals = []string{IKEProposal}
	ESPProposals = []string{ESPProposal}
)

// Values reported by VICI list-sas for a compliant SA.
var (
	AllowedIKEEncr   = map[string]int{"AES_GCM_16": 256}
	AllowedPRF       = map[string]bool{"PRF_HMAC_SHA2_384": true, "PRF_HMAC_SHA2_512": true}
	AllowedInitialKE = map[string]bool{"ECP_384": true, "MODP_3072": true, "MODP_4096": true}
	RequiredADDKE    = "ML_KEM_1024"
	AllowedESPEncr   = map[string]int{"AES_GCM_16": 256}
	// Child SAs created with IKE_AUTH carry no KE; rekeyed ones must use ML-KEM-1024.
	AllowedChildKE = map[string]bool{"": true, "ML_KEM_1024": true}
)

// IANA IKEv2 registry values used by the on-the-wire check.
const (
	TransformENCR   = 1
	TransformPRF    = 2
	TransformINTEG  = 3
	TransformKE     = 4
	TransformESN    = 5
	TransformADDKE1 = 6 // ADDKE1..7 are 6..12

	EncrAESGCM16 = 20
	PRFSHA2_384  = 6
	PRFSHA2_512  = 7
	KEECP384     = 20
	KEMODP3072   = 15
	KEMODP4096   = 16
	KEMLKEM512   = 35
	KEMLKEM768   = 36
	KEMLKEM1024  = 37

	AttrKeyLength = 14

	NotifyFragmentationSupported = 16430
	NotifySignatureHashAlgs      = 16431
	NotifyIntermediateSupported  = 16438
	HashIdentity                 = 5

	ExchIKESAInit       = 34
	ExchIKEAuth         = 35
	ExchCreateChildSA   = 36
	ExchInformational   = 37
	ExchIKEIntermediate = 43
	ExchIKEFollowupKE   = 44
)

// X.509 OIDs (NIST CSOR).
const (
	OIDMLDSA44 = "2.16.840.1.101.3.4.3.17"
	OIDMLDSA65 = "2.16.840.1.101.3.4.3.18"
	OIDMLDSA87 = "2.16.840.1.101.3.4.3.19"
)

// strongSwan plugins that may be loaded. None of them implements a
// cryptographic primitive except `openssl` (run with fips_mode=1). `nonce`
// only wraps the RNG registered by the openssl plugin.
var AllowedPlugins = map[string]bool{
	"openssl": true, "nonce": true, "pem": true, "pkcs8": true, "x509": true,
	"constraints": true, "revocation": true, "pubkey": true,
	"kernel-netlink": true, "kernel-libipsec": true, "kernel-pfroute": true,
	"kernel-pfkey": true, "kernel-wfp": true, "kernel-iph": true,
	"socket-default": true, "socket-win": true, "vici": true, "updown": true,
	"charon-svc": true, "counters": true,
}

// Plugins that must never be loaded (own crypto, or debugging key export).
var ForbiddenPlugins = []string{
	"aes", "aesni", "des", "rc2", "sha1", "sha2", "sha3", "md4", "md5",
	"gmp", "curve25519", "ml", "random", "rdrand", "drbg", "kdf", "hmac",
	"cmac", "xcbc", "gcm", "ccm", "ctr", "chapoly", "fips-prf", "mgf1",
	"botan", "wolfssl", "af-alg", "gcrypt", "compsigs", "save-keys",
	"test-vectors", "load-tester", "pkcs11", "tpm",
}

// Pinned versions. FIPSProviderVersion must equal the version listed on the
// CMVP certificate (OpenSSL FIPS Provider, #5586, Security Policy Table 2).
const (
	MinStrongSwan       = "6.2.0"
	FIPSProviderVersion = "3.5.9"
	CMVPCertificate     = "5586"
)
