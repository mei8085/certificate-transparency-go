// Copyright 2026 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ct

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/google/certificate-transparency-go/tls"
)

// The extensions are part of the CertificateTimestamp structure that the log
// actually signs (RFC 6962, section 3.2).  The tests in this file bridge
// signature serialization (SerializeSCTSignatureInput / tls.Marshal) with
// real signature verification (tls.CreateSignature /
// SignatureVerifier.VerifySCTSignature), so that the authenticated-byte
// contract of the extensions field is protected for both x509 entries and
// precertificate entries.

const (
	// sctExtBindingHex is a non-empty, legal CTExtensions payload.  Logs may
	// return any opaque bytes here; these tests only require that the exact
	// bytes the log signed are the bytes that get authenticated.
	sctExtBindingHex = "deadbeef0102"
	// sctExtBindingLengthPrefix is the RFC 6962 uint16 length prefix for the
	// payload above (6 bytes: 0x0006).
	sctExtBindingLengthPrefix = "0006"

	// sctExtBindingCertInputHex is the full RFC 6962 section 3.2
	// digitally-signed structure for an x509_entry carrying the non-empty
	// extensions above.  The fixed fields mirror the KAT vectors in
	// serialization_test.go, with the zero-length extension ("0000") replaced
	// by the 2-byte length prefix and the raw extension payload.
	sctExtBindingCertInputHex =
	// version, 1 byte
	"00" +
		// signature type, 1 byte
		"00" +
		// timestamp, 8 bytes
		"00000000000004d2" +
		// entry type, 2 bytes (x509_entry)
		"0000" +
		// leaf certificate length, 3 bytes
		"00000b" +
		// leaf certificate, 11 bytes
		"6365727469666963617465" +
		// extensions length, 2 bytes
		sctExtBindingLengthPrefix +
		// extensions, 6 bytes
		sctExtBindingHex

	// sctExtBindingPrecertInputHex is the equivalent KAT for a precert_entry.
	sctExtBindingPrecertInputHex =
	// version, 1 byte
	"00" +
		// signature type, 1 byte
		"00" +
		// timestamp, 8 bytes
		"00000000000004d2" +
		// entry type, 2 bytes (precert_entry)
		"0001" +
		// issuer key hash, 32 bytes
		"69616d617075626c69636b657973686174776f66697665736978646967657374" +
		// tbs certificate length, 3 bytes
		"000003" +
		// tbs certificate, 3 bytes
		"746273" +
		// extensions length, 2 bytes
		sctExtBindingLengthPrefix +
		// extensions, 6 bytes
		sctExtBindingHex
)

// sctExtBindingBytes returns the raw, non-empty extension payload.
func sctExtBindingBytes(t *testing.T) CTExtensions {
	t.Helper()
	exts, err := hex.DecodeString(sctExtBindingHex)
	if err != nil {
		t.Fatalf("failed to decode test extensions: %v", err)
	}
	return CTExtensions(exts)
}

// sctExtBindingSigner holds a freshly generated log key's signing and
// verification callbacks, so that signatures are produced and checked with a
// real cryptographic key rather than a hard-coded vector.
type sctExtBindingSigner struct {
	name   string
	sign   func(t *testing.T, data []byte) DigitallySigned
	verify SignatureVerifier
}

func newSCTExtBindingSigners(t *testing.T) []sctExtBindingSigner {
	t.Helper()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA P-256 key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA-2048 key: %v", err)
	}

	return []sctExtBindingSigner{
		{
			name: "ECDSA-P256",
			sign: func(t *testing.T, data []byte) DigitallySigned {
				t.Helper()
				sig, err := tls.CreateSignature(*ecKey, tls.SHA256, data)
				if err != nil {
					t.Fatalf("tls.CreateSignature(ECDSA) failed: %v", err)
				}
				return DigitallySigned(sig)
			},
			verify: mustCreateSignatureVerifier(t, ecKey.Public()),
		},
		{
			name: "RSA-2048",
			sign: func(t *testing.T, data []byte) DigitallySigned {
				t.Helper()
				sig, err := tls.CreateSignature(*rsaKey, tls.SHA256, data)
				if err != nil {
					t.Fatalf("tls.CreateSignature(RSA) failed: %v", err)
				}
				return DigitallySigned(sig)
			},
			verify: mustCreateSignatureVerifier(t, rsaKey.Public()),
		},
	}
}

// signSCT serializes the RFC 6962 section 3.2 signature input for sct/entry
// and produces a real log signature over those exact bytes.
func signSCT(t *testing.T, signer sctExtBindingSigner, sct SignedCertificateTimestamp, entry LogEntry) SignedCertificateTimestamp {
	t.Helper()
	data, err := SerializeSCTSignatureInput(sct, entry)
	if err != nil {
		t.Fatalf("SerializeSCTSignatureInput() failed: %v", err)
	}
	sct.Signature = signer.sign(t, data)
	return sct
}

// verifySCTAllEntries exercises every entry point that verifies an SCT
// signature and returns the verdict of each, so a test can assert that all
// entry points authenticate the same bytes for the same SCT:
//   - SignatureVerifier.VerifySCTSignature: verifies the serialized
//     CertificateTimestamp directly;
//   - SignatureVerifier.VerifySignature over SerializeSCTSignatureInput:
//     the two sub-steps that the entry point above is built from;
//   - a tls.Marshal / tls.Unmarshal round trip of the SCT followed by
//     verification: protects the on-the-wire serialization of the signature.
func verifySCTAllEntries(t *testing.T, verifier SignatureVerifier, sct SignedCertificateTimestamp, entry LogEntry) map[string]error {
	t.Helper()
	verdicts := make(map[string]error)

	verdicts["VerifySCTSignature"] = verifier.VerifySCTSignature(sct, entry)

	data, err := SerializeSCTSignatureInput(sct, entry)
	if err != nil {
		t.Fatalf("SerializeSCTSignatureInput() failed: %v", err)
	}
	verdicts["VerifySignature"] = verifier.VerifySignature(data, tls.DigitallySigned(sct.Signature))

	// Re-serialize and re-parse the SCT as it would travel over the wire;
	// the signature must still verify against the same authenticated bytes.
	raw, err := tls.Marshal(sct)
	if err != nil {
		t.Fatalf("tls.Marshal(SCT) failed: %v", err)
	}
	var wireSCT SignedCertificateTimestamp
	if rest, err := tls.Unmarshal(raw, &wireSCT); err != nil {
		t.Fatalf("tls.Unmarshal(SCT) failed: %v", err)
	} else if len(rest) != 0 {
		t.Fatalf("tls.Unmarshal(SCT) returned %d trailing bytes", len(rest))
	}
	verdicts["WireRoundTrip"] = verifier.VerifySCTSignature(wireSCT, entry)

	return verdicts
}

// assertAllVerdictsEqual checks that every verification entry point reached
// the same verdict (all accepted, or all rejected).
func assertAllVerdictsEqual(t *testing.T, verdicts map[string]error, wantAccept bool) {
	t.Helper()
	for name, err := range verdicts {
		if wantAccept && err != nil {
			t.Errorf("%s: verification unexpectedly failed: %v", name, err)
		}
		if !wantAccept && err == nil {
			t.Errorf("%s: verification unexpectedly succeeded", name)
		}
	}
}

// TestSerializeV1SCTSignatureInputBindsNonEmptyExtensionsKAT pins down the
// exact authenticated bytes for a legal, non-empty extensions field, for
// both entry types.  In particular the extension payload must be the raw
// bytes the log signed, prefixed by the RFC 6962 uint16 length.
func TestSerializeV1SCTSignatureInputBindsNonEmptyExtensionsKAT(t *testing.T) {
	exts := sctExtBindingBytes(t)

	var tests = []struct {
		desc  string
		entry LogEntry
		want  string
	}{
		{
			desc:  "x509 entry",
			entry: defaultCertificateLogEntry(),
			want:  sctExtBindingCertInputHex,
		},
		{
			desc:  "precert entry",
			entry: defaultPrecertLogEntry(),
			want:  sctExtBindingPrecertInputHex,
		},
	}
	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			sct := defaultSCT()
			sct.Extensions = exts

			got, err := SerializeSCTSignatureInput(sct, test.entry)
			if err != nil {
				t.Fatalf("SerializeSCTSignatureInput() failed: %v", err)
			}
			if want := mustDehex(t, test.want); !bytes.Equal(got, want) {
				t.Fatalf("serialized signature input does not match RFC 6962 KAT:\ngot:  %x\nwant: %x", got, want)
			}

			// The tail of the structure must be exactly the uint16 length
			// prefix followed by the original extension bytes; nothing may
			// re-encode or replace the payload the log signed.
			wantTail := append(mustDehex(t, sctExtBindingLengthPrefix), []byte(exts)...)
			if !bytes.HasSuffix(got, wantTail) {
				t.Fatalf("serialized input tail does not preserve the signed extension bytes:\ngot tail: %x\nwant:     %x", got, wantTail)
			}
		})
	}
}

// TestSCTNonEmptyExtensionsSignatureRoundTrip is the end-to-end bridge
// between signing and verification: a real log key signs the serialized
// CertificateTimestamp (including non-empty extensions), and every
// verification entry point must accept it, for both x509 and precert
// entries.
func TestSCTNonEmptyExtensionsSignatureRoundTrip(t *testing.T) {
	exts := sctExtBindingBytes(t)
	entries := map[string]LogEntry{
		"x509 entry":    defaultCertificateLogEntry(),
		"precert entry": defaultPrecertLogEntry(),
	}

	for _, signer := range newSCTExtBindingSigners(t) {
		for entryDesc, entry := range entries {
			t.Run(signer.name+"/"+entryDesc, func(t *testing.T) {
				sct := defaultSCT()
				sct.Extensions = CTExtensions(append([]byte(nil), exts...))

				signed := signSCT(t, signer, sct, entry)
				verdicts := verifySCTAllEntries(t, signer.verify, signed, entry)
				assertAllVerdictsEqual(t, verdicts, true)

				// Acceptance must not have silently altered the authenticated
				// extension bytes.
				if !bytes.Equal(signed.Extensions, exts) {
					t.Fatalf("signed extensions changed: got %x, want %x", signed.Extensions, exts)
				}
			})
		}
	}
}

// TestSCTVerificationRejectsUnsignedExtensionChanges proves that the
// extensions are authenticated material: any change made after signing must
// be rejected by every verification entry point, on both entry types.
func TestSCTVerificationRejectsUnsignedExtensionChanges(t *testing.T) {
	exts := sctExtBindingBytes(t)
	entries := map[string]LogEntry{
		"x509 entry":    defaultCertificateLogEntry(),
		"precert entry": defaultPrecertLogEntry(),
	}

	// Mutations that were not covered by the signature.  Each one keeps the
	// rest of the SCT (and the signature itself) untouched.
	mutations := map[string]func(CTExtensions) CTExtensions{
		"flip a payload byte": func(e CTExtensions) CTExtensions {
			out := append(CTExtensions(nil), e...)
			out[0] ^= 0xff
			return out
		},
		"append an unsigned byte": func(e CTExtensions) CTExtensions {
			return append(append(CTExtensions(nil), e...), 0x03)
		},
		"truncate the payload": func(e CTExtensions) CTExtensions {
			return append(CTExtensions(nil), e[:len(e)-1]...)
		},
		"drop the extensions": func(_ CTExtensions) CTExtensions {
			return CTExtensions{}
		},
	}

	for _, signer := range newSCTExtBindingSigners(t) {
		for entryDesc, entry := range entries {
			for mutDesc, mutate := range mutations {
				t.Run(signer.name+"/"+entryDesc+"/"+mutDesc, func(t *testing.T) {
					sct := defaultSCT()
					sct.Extensions = CTExtensions(append([]byte(nil), exts...))
					signed := signSCT(t, signer, sct, entry)

					// Sanity check: the unmutated SCT is accepted everywhere.
					assertAllVerdictsEqual(t, verifySCTAllEntries(t, signer.verify, signed, entry), true)

					signed.Extensions = mutate(signed.Extensions)
					assertAllVerdictsEqual(t, verifySCTAllEntries(t, signer.verify, signed, entry), false)
				})
			}
		}
	}
}

// TestSCTSignatureIgnoresUnsignedLeafExtensions pins the boundary of the
// authenticated material: the signature is over the SCT's own extensions
// (RFC 6962 section 3.2).  The extensions carried inside the leaf's
// TimestampedEntry are not part of the CertificateTimestamp structure, so
// changing them without touching the SCT must not invalidate the signature.
// This is the counterpart to TestSCTVerificationRejectsUnsignedExtensionChanges
// and prevents a verifier from accepting or rejecting based on the wrong
// copy of the extensions.
func TestSCTSignatureIgnoresUnsignedLeafExtensions(t *testing.T) {
	exts := sctExtBindingBytes(t)
	entries := map[string]func() LogEntry{
		"x509 entry":    defaultCertificateLogEntry,
		"precert entry": defaultPrecertLogEntry,
	}

	for _, signer := range newSCTExtBindingSigners(t) {
		for entryDesc, newEntry := range entries {
			t.Run(signer.name+"/"+entryDesc, func(t *testing.T) {
				entry := newEntry()
				sct := defaultSCT()
				sct.Extensions = CTExtensions(append([]byte(nil), exts...))
				signed := signSCT(t, signer, sct, entry)

				// Populate the leaf's own extensions with unrelated,
				// unsigned data; the SCT signature must still verify through
				// every entry point because the signed bytes are unchanged.
				entry.Leaf.TimestampedEntry.Extensions = CTExtensions([]byte("unsigned leaf extensions"))
				assertAllVerdictsEqual(t, verifySCTAllEntries(t, signer.verify, signed, entry), true)

				// Conversely, dropping the leaf extensions again must keep
				// the same (accepting) verdict.
				entry.Leaf.TimestampedEntry.Extensions = nil
				assertAllVerdictsEqual(t, verifySCTAllEntries(t, signer.verify, signed, entry), true)
			})
		}
	}
}

// TestMarshalUnmarshalSCTPreservesNonEmptyExtensions ensures the on-the-wire
// TLS representation round-trips the non-empty extensions losslessly, so the
// bytes that arrive at the verifier are exactly those the log signed.
func TestMarshalUnmarshalSCTPreservesNonEmptyExtensions(t *testing.T) {
	sct := defaultSCT()
	sct.Extensions = sctExtBindingBytes(t)

	raw, err := tls.Marshal(sct)
	if err != nil {
		t.Fatalf("tls.Marshal(SCT) failed: %v", err)
	}

	// The wire form must contain the uint16 length prefix followed by the raw
	// signed extension payload (the DigitallySigned structure follows, so the
	// extensions are not the literal tail of the marshalled SCT).  Their
	// position follows the fixed version (1 byte), LogID (32 bytes) and
	// timestamp (8 bytes) header.
	wantTail := append(mustDehex(t, sctExtBindingLengthPrefix), []byte(sct.Extensions)...)
	headerLen := 1 + sha256.Size + 8
	if got, want := raw[headerLen:headerLen+len(wantTail)], wantTail; !bytes.Equal(got, want) {
		t.Fatalf("marshalled SCT does not preserve extension bytes:\ngot: %x\nwant: %x", got, want)
	}

	var got SignedCertificateTimestamp
	if rest, err := tls.Unmarshal(raw, &got); err != nil {
		t.Fatalf("tls.Unmarshal(SCT) failed: %v", err)
	} else if len(rest) != 0 {
		t.Fatalf("tls.Unmarshal(SCT) returned %d trailing bytes", len(rest))
	}
	if !bytes.Equal(got.Extensions, sct.Extensions) {
		t.Fatalf("extensions did not round-trip: got %x, want %x", got.Extensions, sct.Extensions)
	}
}
