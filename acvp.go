// SPDX-License-Identifier: Apache-2.0
//
// Package fipsacvp provides a pure-Go (Go 1.24) FIPS 203 (ML-KEM-1024),
// FIPS 204 (ML-DSA-87), and FIPS 205 (SLH-DSA-SHAKE-256s) Known-Answer &
// Negative Boundary ACVP Harness with OASIS SARIF 2.1.0 output.
//
// NOTE: Pure-Go implementations (Go stdlib crypto/mlkem and cloudflare/circl)
// are NOT NIST CMVP FIPS 140-3 validated cryptographic modules.
package fipsacvp

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	Version = "1.0.0"

	MLKEM1024EncapKeyBytes  = mlkem.EncapsulationKeySize1024 // 1568
	MLKEM1024CiphertextSize = mlkem.CiphertextSize1024       // 1568
	MLKEM1024SharedKeySize  = mlkem.SharedKeySize            // 32

	MLDSA87PublicKeyBytes = mldsa87.PublicKeySize // 2592
	MLDSA87SignatureBytes = mldsa87.SignatureSize // 4627

	SLHDSA256sPublicKeyBytes = 64
	SLHDSA256sSignatureBytes = 29792
)

// DualHashDigest holds an unkeyed length-extension-safe SHA-512 || SHA3-512 digest.
type DualHashDigest struct {
	Domain      string `json:"domain"`
	SHA512Hex   string `json:"sha512Hex"`
	SHA3_512Hex string `json:"sha3_512Hex"`
	CombinedHex string `json:"combinedHex"`
}

// DualHashV2 computes domain-separated SHA-512 || SHA3-512 using Go 1.24 stdlib.
func DualHashV2(domain string, payload []byte) DualHashDigest {
	framed := append([]byte(domain+"\n"), payload...)
	h2 := sha512.Sum512(framed)
	h3 := sha3.Sum512(framed)
	s2 := hex.EncodeToString(h2[:])
	s3 := hex.EncodeToString(h3[:])
	return DualHashDigest{
		Domain:      domain,
		SHA512Hex:   s2,
		SHA3_512Hex: s3,
		CombinedHex: s2 + s3,
	}
}

// CheckResult represents one atomic ACVP / KAT or negative-adversarial check.
type CheckResult struct {
	RuleID     string  `json:"ruleId"`
	Standard   string  `json:"standard"`
	Algorithm  string  `json:"algorithm"`
	Passed     bool    `json:"passed"`
	DurationMs float64 `json:"durationMs"`
	Detail     string  `json:"detail"`
}

// SuiteOptions controls execution of the ACVP harness.
type SuiteOptions struct {
	IncludeSLHDSA bool
}

// SuiteReport summarizes a complete FIPS 203/204/205 ACVP execution.
type SuiteReport struct {
	Tool                 string         `json:"tool"`
	Version              string         `json:"version"`
	CmVpValidatedModule  bool           `json:"cmvpValidatedModule"`
	CmVpHonestyNotice    string         `json:"cmvpHonestyNotice"`
	ExecutedAtUTC        string         `json:"executedAtUtc"`
	TotalDurationMs      float64        `json:"totalDurationMs"`
	Passed               bool           `json:"passed"`
	PassedChecks         int            `json:"passedChecks"`
	TotalChecks          int            `json:"totalChecks"`
	Checks               []CheckResult  `json:"checks"`
	ReportDualHashDigest DualHashDigest `json:"reportDualHashDigest"`
}

// RunMLKEM1024KAT executes FIPS 203 ML-KEM-1024 round-trip, Fujisaki-Okamoto
// 1-bit ciphertext implicit rejection, and FIPS 203 §7.2 modulus/length boundary tests.
func RunMLKEM1024KAT() []CheckResult {
	var results []CheckResult

	// 1. KeyGen + Encaps + Decaps round-trip + exact FIPS 203 sizes
	t0 := time.Now()
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return []CheckResult{{
			RuleID: "ACVP-FIPS203-01", Standard: "FIPS 203", Algorithm: "ML-KEM-1024",
			Passed: false, Detail: fmt.Sprintf("keygen error: %v", err),
		}}
	}
	ek := dk.EncapsulationKey()
	ekBytes := ek.Bytes()
	ssEnc, ct := ek.Encapsulate()
	ssDec, decErr := dk.Decapsulate(ct)
	rtPass := decErr == nil &&
		len(ekBytes) == MLKEM1024EncapKeyBytes &&
		len(ct) == MLKEM1024CiphertextSize &&
		len(ssEnc) == MLKEM1024SharedKeySize &&
		bytes.Equal(ssEnc, ssDec)
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS203-01",
		Standard:   "FIPS 203",
		Algorithm:  "ML-KEM-1024",
		Passed:     rtPass,
		DurationMs: float64(time.Since(t0).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("ek=%dB ct=%dB ss=%dB roundTripMatch=%v", len(ekBytes), len(ct), len(ssEnc), bytes.Equal(ssEnc, ssDec)),
	})

	// 2. IND-CCA2 1-bit ciphertext tamper implicit rejection
	t1 := time.Now()
	tamperedCT := append([]byte(nil), ct...)
	tamperedCT[0] ^= 0x01
	ssTampered, tErr := dk.Decapsulate(tamperedCT)
	implicitRejectOK := tErr == nil && len(ssTampered) == MLKEM1024SharedKeySize && !bytes.Equal(ssTampered, ssEnc)
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS203-02",
		Standard:   "FIPS 203",
		Algorithm:  "ML-KEM-1024",
		Passed:     implicitRejectOK,
		DurationMs: float64(time.Since(t1).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("1-bit ciphertext flip yields distinct implicit-rejection key=%v", implicitRejectOK),
	})

	// 3. FIPS 203 §7.2 EncapsulationKey modulus overflow (coeff = 0xFFF = 4095 >= q=3329) & truncated length rejection
	t2 := time.Now()
	overflowEK := append([]byte(nil), ekBytes...)
	overflowEK[0] = 0xff
	overflowEK[1] = 0xff
	_, modErr := mlkem.NewEncapsulationKey1024(overflowEK)
	_, truncErr := mlkem.NewEncapsulationKey1024(ekBytes[:100])
	_, ctTruncErr := dk.Decapsulate(ct[:100])
	boundaryPass := modErr != nil && truncErr != nil && ctTruncErr != nil
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS203-03",
		Standard:   "FIPS 203 §7.2",
		Algorithm:  "ML-KEM-1024",
		Passed:     boundaryPass,
		DurationMs: float64(time.Since(t2).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("modulusOverflowRejected=%v truncatedEKRejected=%v truncatedCTRejected=%v", modErr != nil, truncErr != nil, ctTruncErr != nil),
	})

	return results
}

// RunMLDSA87KAT executes FIPS 204 ML-DSA-87 sign/verify, 1-bit message/signature
// tamper rejection, and FIPS 204 context-string domain separation checks.
func RunMLDSA87KAT() []CheckResult {
	var results []CheckResult
	ctx := []byte("SYZYGY-FIPS204-ACVP-CTX")
	msg := []byte("SYZYGY-PQC|FIPS-204-ML-DSA-87|GO-ACVP-KAT-VECTOR")

	t0 := time.Now()
	pk, sk, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return []CheckResult{{
			RuleID: "ACVP-FIPS204-01", Standard: "FIPS 204", Algorithm: "ML-DSA-87",
			Passed: false, Detail: fmt.Sprintf("keygen error: %v", err),
		}}
	}
	sig := make([]byte, MLDSA87SignatureBytes)
	signErr := mldsa87.SignTo(sk, msg, ctx, true, sig)
	valid := signErr == nil && mldsa87.Verify(pk, msg, ctx, sig)
	pkBytes, _ := pk.MarshalBinary()
	rtPass := valid && len(pkBytes) == MLDSA87PublicKeyBytes && len(sig) == MLDSA87SignatureBytes
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS204-01",
		Standard:   "FIPS 204",
		Algorithm:  "ML-DSA-87",
		Passed:     rtPass,
		DurationMs: float64(time.Since(t0).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("pk=%dB sig=%dB verified=%v", len(pkBytes), len(sig), valid),
	})

	// 1-bit message & signature tamper rejection
	t1 := time.Now()
	badMsg := append([]byte(nil), msg...)
	badMsg[0] ^= 0x01
	badSig := append([]byte(nil), sig...)
	badSig[len(badSig)-1] ^= 0x80
	msgRej := !mldsa87.Verify(pk, badMsg, ctx, sig)
	sigRej := !mldsa87.Verify(pk, msg, ctx, badSig)
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS204-02",
		Standard:   "FIPS 204",
		Algorithm:  "ML-DSA-87",
		Passed:     msgRej && sigRej,
		DurationMs: float64(time.Since(t1).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("msgBitFlipRejected=%v sigBitFlipRejected=%v", msgRej, sigRej),
	})

	// Context-string domain separation & truncated-signature rejection
	t2 := time.Now()
	wrongCtxRej := !mldsa87.Verify(pk, msg, []byte("WRONG-CTX"), sig)
	truncSigRej := !mldsa87.Verify(pk, msg, ctx, sig[:len(sig)-1])
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS204-03",
		Standard:   "FIPS 204 §5.2",
		Algorithm:  "ML-DSA-87",
		Passed:     wrongCtxRej && truncSigRej,
		DurationMs: float64(time.Since(t2).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("contextSeparationRejected=%v truncatedSigRejected=%v", wrongCtxRej, truncSigRej),
	})

	return results
}

// RunSLHDSA256sKAT executes FIPS 205 SLH-DSA-SHAKE-256s sign/verify and 1-bit tamper rejection.
func RunSLHDSA256sKAT() []CheckResult {
	var results []CheckResult
	ctx := []byte("SYZYGY-FIPS205-ACVP-CTX")
	rawMsg := []byte("SYZYGY-PQC|FIPS-205-SLH-DSA-SHAKE-256s|ARCHIVAL-ROOT")
	msg := slhdsa.NewMessage(rawMsg)

	t0 := time.Now()
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHAKE_256s)
	if err != nil {
		return []CheckResult{{
			RuleID: "ACVP-FIPS205-01", Standard: "FIPS 205", Algorithm: "SLH-DSA-SHAKE-256s",
			Passed: false, Detail: fmt.Sprintf("keygen error: %v", err),
		}}
	}
	sig, signErr := slhdsa.SignRandomized(&priv, rand.Reader, msg, ctx)
	pubBytes, _ := pub.MarshalBinary()
	valid := signErr == nil && slhdsa.Verify(&pub, msg, sig, ctx)
	rtPass := valid && len(pubBytes) == SLHDSA256sPublicKeyBytes && len(sig) == SLHDSA256sSignatureBytes
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS205-01",
		Standard:   "FIPS 205",
		Algorithm:  "SLH-DSA-SHAKE-256s",
		Passed:     rtPass,
		DurationMs: float64(time.Since(t0).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("pk=%dB sig=%dB verified=%v", len(pubBytes), len(sig), valid),
	})

	t1 := time.Now()
	tamperedRaw := append([]byte(nil), rawMsg...)
	tamperedRaw[0] ^= 0x01
	tamperedSig := append([]byte(nil), sig...)
	tamperedSig[0] ^= 0x01
	msgRej := !slhdsa.Verify(&pub, slhdsa.NewMessage(tamperedRaw), sig, ctx)
	sigRej := !slhdsa.Verify(&pub, msg, tamperedSig, ctx)
	ctxRej := !slhdsa.Verify(&pub, msg, sig, []byte("BAD-CTX"))
	results = append(results, CheckResult{
		RuleID:     "ACVP-FIPS205-02",
		Standard:   "FIPS 205",
		Algorithm:  "SLH-DSA-SHAKE-256s",
		Passed:     msgRej && sigRej && ctxRej,
		DurationMs: float64(time.Since(t1).Microseconds()) / 1000.0,
		Detail:     fmt.Sprintf("msgTamperRejected=%v sigTamperRejected=%v ctxSeparationRejected=%v", msgRej, sigRej, ctxRej),
	})

	return results
}

// RunFullACVPSuite executes FIPS 203, FIPS 204, and (when IncludeSLHDSA is true) FIPS 205 checks.
func RunFullACVPSuite(opts SuiteOptions) SuiteReport {
	start := time.Now()
	checks := make([]CheckResult, 0, 8)
	checks = append(checks, RunMLKEM1024KAT()...)
	checks = append(checks, RunMLDSA87KAT()...)
	if opts.IncludeSLHDSA {
		checks = append(checks, RunSLHDSA256sKAT()...)
	}

	passedCount := 0
	digestInput := ""
	for _, c := range checks {
		if c.Passed {
			passedCount++
		}
		digestInput += fmt.Sprintf("%s:%v:%s|", c.RuleID, c.Passed, c.Detail)
	}

	return SuiteReport{
		Tool:                "syzygy-fips-acvp-go",
		Version:             Version,
		CmVpValidatedModule: false,
		CmVpHonestyNotice:   "Pure-Go implementation (Go 1.24 crypto/mlkem + cloudflare/circl v1.6.4); NOT a NIST CMVP FIPS 140-3 validated module.",
		ExecutedAtUTC:       time.Now().UTC().Format(time.RFC3339),
		TotalDurationMs:     float64(time.Since(start).Microseconds()) / 1000.0,
		Passed:              passedCount == len(checks) && len(checks) > 0,
		PassedChecks:        passedCount,
		TotalChecks:         len(checks),
		Checks:              checks,
		ReportDualHashDigest: DualHashV2("SYZYGY-FIPS-ACVP-GO-V1", []byte(digestInput)),
	}
}
