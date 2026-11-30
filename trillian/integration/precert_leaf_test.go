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

package integration

// This file contains integration tests that exercise the whole path from a
// precertificate chain, through rebuild of the Merkle tree leaf that the log
// commits to, and on to verification of an SCT signature over that leaf.
//
// The interesting case is a precertificate signed by a *dedicated pre-issuer*
// (RFC 6962 s3.1), which carries the CT extended key usage.  The log's leaf
// must not commit to the pre-issuer: the poison extension is dropped, the
// issuer name and authority key identifier are rewritten to the identity of
// the real issuer, and the issuer key hash used in the leaf is taken from the
// certificate after the pre-issuer in the chain.  As a result, the commitment
// for a pre-issued precertificate must be byte-identical to the commitment for
// the same certified content submitted along the ordinary issuance path.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"strings"
	"testing"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/asn1"
	"github.com/google/certificate-transparency-go/ctutil"
	"github.com/google/certificate-transparency-go/tls"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509/pkix"
)

// precertLeafEnv holds a small PKI with a trust root, a dedicated pre-issuer
// (which carries the CT EKU), a leaf key and a fixed set of certified leaf
// contents.  It lets tests compare the leaves produced for a pre-issued
// precertificate with those produced for the ordinary issuance path, where the
// same contents are certified directly by the real issuer.
type precertLeafEnv struct {
	root         *x509.Certificate
	preIssuer    *x509.Certificate
	rootKey      *ecdsa.PrivateKey
	preIssuerKey *ecdsa.PrivateKey
	leafKey      *ecdsa.PrivateKey

	leafTmpl *x509.Certificate // certified contents, no poison/SCT extensions

	// finalCert is the certificate that actually ends up in the issuance
	// chain: the leaf contents signed by the real issuer, with no poison
	// and no embedded SCTs.
	finalCert *x509.Certificate
	// plainPrecert is the same contents with a poison extension, signed
	// directly by the real issuer.
	plainPrecert *x509.Certificate
	// preIssuedPrecert is the same contents with a poison extension, signed
	// by the dedicated pre-issuer.
	preIssuedPrecert *x509.Certificate
}

const precertLeafTestTimestamp = uint64(1700000000000)

func mustECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
	}
	return key
}

// mustCreateCert creates template (signed by parent with priv) and returns the
// re-parsed certificate.
func mustCreateCert(t *testing.T, template, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() failed: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() failed: %v", err)
	}
	return cert
}

// ctPoisonExtension returns the RFC 6962 s3.1 poison extension.
func ctPoisonExtension() pkix.Extension {
	return pkix.Extension{
		Id:       x509.OIDExtensionCTPoison,
		Critical: true,
		Value:    asn1.NullBytes,
	}
}

func newPrecertLeafEnv(t *testing.T) *precertLeafEnv {
	t.Helper()

	notBefore := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := notBefore.Add(90 * 24 * time.Hour)

	env := &precertLeafEnv{
		rootKey:      mustECDSAKey(t),
		preIssuerKey: mustECDSAKey(t),
		leafKey:      mustECDSAKey(t),
	}

	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Leaf Test Root CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter.AddDate(10, 0, 0),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
	}
	env.root = mustCreateCert(t, rootTmpl, rootTmpl, &env.rootKey.PublicKey, env.rootKey)

	preIssuerTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Dedicated Precertificate Pre-Issuer"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		// The special EKU that marks this as a precertificate pre-issuer.
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCertificateTransparency},
		SubjectKeyId: []byte{0x0a, 0x0b, 0x0c, 0x0d},
	}
	env.preIssuer = mustCreateCert(t, preIssuerTmpl, env.root, &env.preIssuerKey.PublicKey, env.rootKey)

	if !ct.IsPreIssuer(env.preIssuer) {
		t.Fatalf("ct.IsPreIssuer(pre-issuer)=false, want true")
	}
	if ct.IsPreIssuer(env.root) {
		t.Fatalf("ct.IsPreIssuer(root)=true, want false")
	}

	env.leafTmpl = &x509.Certificate{
		SerialNumber:       big.NewInt(0xdeadbeef),
		Subject:            pkix.Name{CommonName: "precert leaf"},
		DNSNames:           []string{"leaf.example.com"},
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// The real certificate, as it appears in the issuance chain.
	env.finalCert = mustCreateCert(t, env.leafTmpl, env.root, &env.leafKey.PublicKey, env.rootKey)

	// Ordinary precertificate: poison, signed by the real issuer.
	plainTmpl := *env.leafTmpl
	plainTmpl.ExtraExtensions = []pkix.Extension{ctPoisonExtension()}
	env.plainPrecert = mustCreateCert(t, &plainTmpl, env.root, &env.leafKey.PublicKey, env.rootKey)

	// Pre-issued precertificate: poison, signed by the dedicated pre-issuer.
	preIssuedTmpl := *env.leafTmpl
	preIssuedTmpl.ExtraExtensions = []pkix.Extension{ctPoisonExtension()}
	env.preIssuedPrecert = mustCreateCert(t, &preIssuedTmpl, env.preIssuer, &env.leafKey.PublicKey, env.preIssuerKey)

	// Sanity-check that the fixtures are what the tests assume: the poison
	// extension is present and critical, and the pre-issued precert is signed
	// by an identity different from the real issuer.
	if !env.plainPrecert.IsPrecertificate() || !env.preIssuedPrecert.IsPrecertificate() {
		t.Fatalf("generated precertificates do not carry a CT poison extension")
	}
	if bytes.Equal(env.preIssuedPrecert.RawIssuer, env.root.RawSubject) {
		t.Fatalf("pre-issued precert issuer matches real issuer; fixtures are not exercising the pre-issuer path")
	}
	return env
}

// toASN1Chain converts parsed certificates into the raw chain a client would
// submit to a log.
func toASN1Chain(chain []*x509.Certificate) []ct.ASN1Cert {
	raw := make([]ct.ASN1Cert, len(chain))
	for i, cert := range chain {
		raw[i] = ct.ASN1Cert{Data: cert.Raw}
	}
	return raw
}

// checkPrecertCommitment asserts that leaf commits to exactly the certified
// contents in wantTBS, attributed to wantIssuer as the real issuing identity.
func checkPrecertCommitment(t *testing.T, what string, leaf *ct.MerkleTreeLeaf, wantTBS []byte, wantIssuer *x509.Certificate) {
	t.Helper()

	ts := leaf.TimestampedEntry
	if got, want := ts.EntryType, ct.PrecertLogEntryType; got != want {
		t.Fatalf("%s: leaf EntryType=%v; want %v", what, got, want)
	}
	if ts.PrecertEntry == nil {
		t.Fatalf("%s: leaf has no PrecertEntry", what)
	}
	if got := ts.PrecertEntry.TBSCertificate; !bytes.Equal(got, wantTBS) {
		t.Errorf("%s: committed TBSCertificate does not preserve certified content:\ngot  %x\nwant %x", what, got, wantTBS)
	}
	if got, want := ts.PrecertEntry.IssuerKeyHash, sha256.Sum256(wantIssuer.RawSubjectPublicKeyInfo); got != want {
		t.Errorf("%s: IssuerKeyHash=%x; want %x (real issuer %q)", what, got, want, wantIssuer.Subject.CommonName)
	}

	// The committed TBS must name the real issuer, not any pre-issuer, and
	// must carry that issuer's authority key identifier.
	committed, err := leaf.Precertificate()
	if err != nil {
		t.Fatalf("%s: leaf.Precertificate() failed: %v", what, err)
	}
	if got, want := committed.RawIssuer, wantIssuer.RawSubject; !bytes.Equal(got, want) {
		t.Errorf("%s: committed issuer=%x; want %x", what, got, want)
	}
	if got, want := committed.AuthorityKeyId, wantIssuer.SubjectKeyId; !bytes.Equal(got, want) {
		t.Errorf("%s: committed AuthorityKeyId=%x; want %x", what, got, want)
	}
	if committed.IsPrecertificate() {
		t.Errorf("%s: committed TBS still carries the CT poison extension", what)
	}
}

// TestPrecertLeafCommitment checks that chain input is turned into a leaf that
// commits to the certified contents and to the real issuing identity, for both
// the ordinary and the pre-issuer issuance paths.
func TestPrecertLeafCommitment(t *testing.T) {
	env := newPrecertLeafEnv(t)
	wantTBS := env.finalCert.RawTBSCertificate

	ordinaryChain := []*x509.Certificate{env.plainPrecert, env.root}
	preIssuerChain := []*x509.Certificate{env.preIssuedPrecert, env.preIssuer, env.root}

	t.Run("ordinary-issuance-path", func(t *testing.T) {
		leaf, err := ct.MerkleTreeLeafFromChain(ordinaryChain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
		if err != nil {
			t.Fatalf("ct.MerkleTreeLeafFromChain()=nil,%v; want _,nil", err)
		}
		checkPrecertCommitment(t, "ordinary", leaf, wantTBS, env.root)
	})

	t.Run("pre-issuer-path", func(t *testing.T) {
		leaf, err := ct.MerkleTreeLeafFromChain(preIssuerChain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
		if err != nil {
			t.Fatalf("ct.MerkleTreeLeafFromChain()=nil,%v; want _,nil", err)
		}
		checkPrecertCommitment(t, "pre-issuer", leaf, wantTBS, env.root)
	})

	t.Run("paths-produce-identical-commitments", func(t *testing.T) {
		ordinaryLeaf, err := ct.MerkleTreeLeafFromChain(ordinaryChain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
		if err != nil {
			t.Fatalf("ct.MerkleTreeLeafFromChain(ordinary)=nil,%v; want _,nil", err)
		}
		preIssuerLeaf, err := ct.MerkleTreeLeafFromChain(preIssuerChain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
		if err != nil {
			t.Fatalf("ct.MerkleTreeLeafFromChain(pre-issuer)=nil,%v; want _,nil", err)
		}
		if got, want := preIssuerLeaf.TimestampedEntry.PrecertEntry.TBSCertificate, ordinaryLeaf.TimestampedEntry.PrecertEntry.TBSCertificate; !bytes.Equal(got, want) {
			t.Errorf("pre-issuer TBS differs from ordinary TBS:\npre-issuer %x\nordinary   %x", got, want)
		}
		if got, want := preIssuerLeaf.TimestampedEntry.PrecertEntry.IssuerKeyHash, ordinaryLeaf.TimestampedEntry.PrecertEntry.IssuerKeyHash; got != want {
			t.Errorf("pre-issuer IssuerKeyHash=%x differs from ordinary %x", got, want)
		}
		preIssuerHash, err := ct.LeafHashForLeaf(preIssuerLeaf)
		if err != nil {
			t.Fatalf("ct.LeafHashForLeaf(pre-issuer) failed: %v", err)
		}
		ordinaryHash, err := ct.LeafHashForLeaf(ordinaryLeaf)
		if err != nil {
			t.Fatalf("ct.LeafHashForLeaf(ordinary) failed: %v", err)
		}
		if preIssuerHash != ordinaryHash {
			t.Errorf("pre-issuer leaf hash %x differs from ordinary leaf hash %x", preIssuerHash, ordinaryHash)
		}
	})

	t.Run("raw-chain-input", func(t *testing.T) {
		// A log receives raw DER, not parsed certificates; make sure the raw
		// entry point reaches the same commitment as the parsed one.
		for name, chain := range map[string][]*x509.Certificate{
			"ordinary":   ordinaryChain,
			"pre-issuer": preIssuerChain,
		} {
			fromRaw, err := ct.MerkleTreeLeafFromRawChain(toASN1Chain(chain), ct.PrecertLogEntryType, precertLeafTestTimestamp)
			if err != nil {
				t.Fatalf("%s: ct.MerkleTreeLeafFromRawChain()=nil,%v; want _,nil", name, err)
			}
			checkPrecertCommitment(t, "raw/"+name, fromRaw, wantTBS, env.root)

			fromParsed, err := ct.MerkleTreeLeafFromChain(chain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
			if err != nil {
				t.Fatalf("%s: ct.MerkleTreeLeafFromChain()=nil,%v; want _,nil", name, err)
			}
			if got, want := fromRaw.TimestampedEntry.PrecertEntry.TBSCertificate, fromParsed.TimestampedEntry.PrecertEntry.TBSCertificate; !bytes.Equal(got, want) {
				t.Errorf("%s: raw-chain TBS differs from parsed-chain TBS", name)
			}
			if got, want := fromRaw.TimestampedEntry.PrecertEntry.IssuerKeyHash, fromParsed.TimestampedEntry.PrecertEntry.IssuerKeyHash; got != want {
				t.Errorf("%s: raw-chain IssuerKeyHash=%x differs from parsed-chain %x", name, got, want)
			}
		}
	})

	t.Run("real-issuance-chain-is-consistent", func(t *testing.T) {
		// The committed contents are the real certificate's contents, and the
		// identities involved form a real, verifiable issuance chain.
		if err := env.finalCert.CheckSignatureFrom(env.root); err != nil {
			t.Errorf("finalCert.CheckSignatureFrom(root)=%v; want nil", err)
		}
		if err := env.preIssuer.CheckSignatureFrom(env.root); err != nil {
			t.Errorf("preIssuer.CheckSignatureFrom(root)=%v; want nil", err)
		}
		if err := env.plainPrecert.CheckSignatureFrom(env.root); err != nil {
			t.Errorf("plainPrecert.CheckSignatureFrom(root)=%v; want nil", err)
		}
		if err := env.preIssuedPrecert.CheckSignatureFrom(env.preIssuer); err != nil {
			t.Errorf("preIssuedPrecert.CheckSignatureFrom(preIssuer)=%v; want nil", err)
		}

		leaf, err := ct.MerkleTreeLeafFromChain(preIssuerChain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
		if err != nil {
			t.Fatalf("ct.MerkleTreeLeafFromChain()=nil,%v; want _,nil", err)
		}
		committed, err := leaf.Precertificate()
		if err != nil {
			t.Fatalf("leaf.Precertificate() failed: %v", err)
		}
		if got, want := committed.SerialNumber, env.finalCert.SerialNumber; got.Cmp(want) != 0 {
			t.Errorf("committed serial=%v; want %v", got, want)
		}
		if got, want := committed.DNSNames, env.finalCert.DNSNames; strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("committed DNSNames=%v; want %v", got, want)
		}
		if got, want := committed.KeyUsage, env.finalCert.KeyUsage; got != want {
			t.Errorf("committed KeyUsage=%v; want %v", got, want)
		}
		if !committed.PublicKey.(*ecdsa.PublicKey).Equal(env.leafKey.Public()) {
			t.Errorf("committed public key does not match the certified leaf key")
		}
		// The pre-issuer's identity must not leak into the commitment.
		if bytes.Equal(committed.RawIssuer, env.preIssuer.RawSubject) {
			t.Errorf("committed issuer is the pre-issuer %q; want the real issuer %q", env.preIssuer.Subject.CommonName, env.root.Subject.CommonName)
		}
	})
}

// signLeafSCT produces an SCT over leaf using logKey and returns it together
// with a verifier for the matching log public key.
func signLeafSCT(t *testing.T, logKey *ecdsa.PrivateKey, leaf *ct.MerkleTreeLeaf) (*ct.SignedCertificateTimestamp, *ct.SignatureVerifier) {
	t.Helper()
	sct := &ct.SignedCertificateTimestamp{
		SCTVersion: ct.V1,
		Timestamp:  leaf.TimestampedEntry.Timestamp,
		Extensions: ct.CTExtensions{},
	}
	data, err := ct.SerializeSCTSignatureInput(*sct, ct.LogEntry{Leaf: *leaf})
	if err != nil {
		t.Fatalf("ct.SerializeSCTSignatureInput() failed: %v", err)
	}
	ds, err := tls.CreateSignature(*logKey, tls.SHA256, data)
	if err != nil {
		t.Fatalf("tls.CreateSignature() failed: %v", err)
	}
	sct.Signature = ct.DigitallySigned(ds)

	sv, err := ct.NewSignatureVerifier(logKey.Public())
	if err != nil {
		t.Fatalf("ct.NewSignatureVerifier() failed: %v", err)
	}
	return sct, sv
}

// TestPrecertLeafSCTVerification ties chain input, leaf rebuilding and SCT
// signature verification together: an SCT is signed over a rebuilt leaf and
// must verify against that leaf, and only that leaf.
func TestPrecertLeafSCTVerification(t *testing.T) {
	env := newPrecertLeafEnv(t)
	logKey := mustECDSAKey(t)

	chains := map[string][]*x509.Certificate{
		"ordinary":   {env.plainPrecert, env.root},
		"pre-issuer": {env.preIssuedPrecert, env.preIssuer, env.root},
	}

	for name, chain := range chains {
		t.Run(name, func(t *testing.T) {
			leaf, err := ct.MerkleTreeLeafFromChain(chain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
			if err != nil {
				t.Fatalf("ct.MerkleTreeLeafFromChain()=nil,%v; want _,nil", err)
			}
			sct, sv := signLeafSCT(t, logKey, leaf)

			if err := sv.VerifySCTSignature(*sct, ct.LogEntry{Leaf: *leaf}); err != nil {
				t.Errorf("VerifySCTSignature(rebuilt leaf)=%v; want nil", err)
			}
			// The public helper follows the same contract.
			if err := ctutil.VerifySCT(logKey.Public(), chain, sct, false); err != nil {
				t.Errorf("ctutil.VerifySCT(chain)=%v; want nil", err)
			}

			// A leaf that attributes the contents to the wrong issuer (here,
			// the pre-issuer) must not verify against the SCT: the signature
			// binds the commitment to the real issuer's key hash.
			wrongLeaf := &ct.MerkleTreeLeaf{
				Version:  ct.V1,
				LeafType: ct.TimestampedEntryLeafType,
				TimestampedEntry: &ct.TimestampedEntry{
					Timestamp:  precertLeafTestTimestamp,
					EntryType:  ct.PrecertLogEntryType,
					Extensions: ct.CTExtensions{},
					PrecertEntry: &ct.PreCert{
						IssuerKeyHash:  sha256.Sum256(env.preIssuer.RawSubjectPublicKeyInfo),
						TBSCertificate: leaf.TimestampedEntry.PrecertEntry.TBSCertificate,
					},
				},
			}
			if err := sv.VerifySCTSignature(*sct, ct.LogEntry{Leaf: *wrongLeaf}); err == nil {
				t.Errorf("VerifySCTSignature(leaf with pre-issuer key hash)=nil; want error")
			}

			// Likewise, a leaf that commits to different content must not verify.
			tampered := *leaf.TimestampedEntry.PrecertEntry
			tampered.TBSCertificate = append([]byte{}, tampered.TBSCertificate...)
			tampered.TBSCertificate[len(tampered.TBSCertificate)-1] ^= 0xff
			tamperedLeaf := &ct.MerkleTreeLeaf{
				Version:  ct.V1,
				LeafType: ct.TimestampedEntryLeafType,
				TimestampedEntry: &ct.TimestampedEntry{
					Timestamp:    precertLeafTestTimestamp,
					EntryType:    ct.PrecertLogEntryType,
					Extensions:   ct.CTExtensions{},
					PrecertEntry: &tampered,
				},
			}
			if err := sv.VerifySCTSignature(*sct, ct.LogEntry{Leaf: *tamperedLeaf}); err == nil {
				t.Errorf("VerifySCTSignature(leaf with tampered TBS)=nil; want error")
			}
		})
	}
}

// TestEmbeddedSCTLeafRebuild checks the other direction of leaf rebuilding: a
// final certificate that embeds an SCT must map back to the precertificate
// leaf that the SCT was issued over, so that the signature verifies.
func TestEmbeddedSCTLeafRebuild(t *testing.T) {
	env := newPrecertLeafEnv(t)
	logKey := mustECDSAKey(t)
	preIssuerChain := []*x509.Certificate{env.preIssuedPrecert, env.preIssuer, env.root}

	precertLeaf, err := ct.MerkleTreeLeafFromChain(preIssuerChain, ct.PrecertLogEntryType, precertLeafTestTimestamp)
	if err != nil {
		t.Fatalf("ct.MerkleTreeLeafFromChain()=nil,%v; want _,nil", err)
	}
	sct, sv := signLeafSCT(t, logKey, precertLeaf)

	// Mint the final certificate with the SCT embedded in an SCT list
	// extension, as a CA would after collecting the SCT.
	sctBytes, err := tls.Marshal(*sct)
	if err != nil {
		t.Fatalf("tls.Marshal(SCT) failed: %v", err)
	}
	embedTmpl := *env.leafTmpl
	embedTmpl.SCTList = x509.SignedCertificateTimestampList{
		SCTList: []x509.SerializedSCT{{Val: sctBytes}},
	}
	embeddedFinal := mustCreateCert(t, &embedTmpl, env.root, &env.leafKey.PublicKey, env.rootKey)
	if len(embeddedFinal.SCTList.SCTList) != 1 {
		t.Fatalf("embedded final cert carries %d SCTs; want 1", len(embeddedFinal.SCTList.SCTList))
	}

	embeddedChain := []*x509.Certificate{embeddedFinal, env.root}

	t.Run("rebuilt-leaf-matches-certified-content", func(t *testing.T) {
		leaf, err := ct.MerkleTreeLeafForEmbeddedSCT(embeddedChain, sct.Timestamp)
		if err != nil {
			t.Fatalf("ct.MerkleTreeLeafForEmbeddedSCT()=nil,%v; want _,nil", err)
		}
		if got, want := leaf.TimestampedEntry.Timestamp, sct.Timestamp; got != want {
			t.Errorf("rebuilt leaf timestamp=%d; want %d", got, want)
		}
		checkPrecertCommitment(t, "embedded", leaf, env.finalCert.RawTBSCertificate, env.root)
	})

	t.Run("rebuilt-leaf-verifies-sct", func(t *testing.T) {
		leaf, err := ct.MerkleTreeLeafForEmbeddedSCT(embeddedChain, sct.Timestamp)
		if err != nil {
			t.Fatalf("ct.MerkleTreeLeafForEmbeddedSCT()=nil,%v; want _,nil", err)
		}
		if err := sv.VerifySCTSignature(*sct, ct.LogEntry{Leaf: *leaf}); err != nil {
			t.Errorf("VerifySCTSignature(embedded rebuild)=%v; want nil", err)
		}
		if err := ctutil.VerifySCT(logKey.Public(), embeddedChain, sct, true); err != nil {
			t.Errorf("ctutil.VerifySCT(embedded)=%v; want nil", err)
		}
	})
}

// TestPrecertLeafBuildFailures checks that insufficient or inconsistent build
// material produces distinct, recognizable failures rather than a leaf that
// commits to the wrong thing.
func TestPrecertLeafBuildFailures(t *testing.T) {
	env := newPrecertLeafEnv(t)
	logKey := mustECDSAKey(t)

	tests := []struct {
		name    string
		fn      func() error
		wantSub string
	}{
		{
			name: "precert-without-issuer",
			fn: func() error {
				_, err := ct.MerkleTreeLeafFromChain([]*x509.Certificate{env.plainPrecert}, ct.PrecertLogEntryType, precertLeafTestTimestamp)
				return err
			},
			wantSub: "no issuer cert available for precert leaf building",
		},
		{
			name: "pre-issuer-without-real-issuer",
			fn: func() error {
				_, err := ct.MerkleTreeLeafFromChain([]*x509.Certificate{env.preIssuedPrecert, env.preIssuer}, ct.PrecertLogEntryType, precertLeafTestTimestamp)
				return err
			},
			wantSub: "no issuer cert available for pre-issuer",
		},
		{
			name: "precert-without-poison-extension",
			fn: func() error {
				_, err := x509.BuildPrecertTBS(env.finalCert.RawTBSCertificate, nil)
				return err
			},
			wantSub: "no extension of specified type present",
		},
		{
			name: "pre-issuer-lacks-ct-eku",
			fn: func() error {
				_, err := x509.BuildPrecertTBS(env.plainPrecert.RawTBSCertificate, env.root)
				return err
			},
			wantSub: "CertificateTransparency extended key usage",
		},
		{
			name: "embedded-rebuild-without-issuer",
			fn: func() error {
				_, err := ct.MerkleTreeLeafForEmbeddedSCT([]*x509.Certificate{env.finalCert}, precertLeafTestTimestamp)
				return err
			},
			wantSub: "no issuer cert available for precert leaf building",
		},
		{
			name: "embedded-rebuild-without-sct-list",
			fn: func() error {
				_, err := ct.MerkleTreeLeafForEmbeddedSCT([]*x509.Certificate{env.finalCert, env.root}, precertLeafTestTimestamp)
				return err
			},
			wantSub: "no extension of specified type present",
		},
		{
			name: "unknown-entry-type",
			fn: func() error {
				_, err := ct.MerkleTreeLeafFromChain([]*x509.Certificate{env.finalCert, env.root}, ct.LogEntryType(99), precertLeafTestTimestamp)
				return err
			},
			wantSub: "unknown LogEntryType",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.fn()
			if err == nil {
				t.Fatalf("%s: got nil error; want error containing %q", test.name, test.wantSub)
			}
			if !strings.Contains(err.Error(), test.wantSub) {
				t.Errorf("%s: got error %q; want it to contain %q", test.name, err, test.wantSub)
			}
		})
	}

	// Distinguishability: the two short-chain failures must not collapse into
	// a single message, otherwise a caller cannot tell which material is
	// missing.
	_, errNoIssuer := ct.MerkleTreeLeafFromChain([]*x509.Certificate{env.plainPrecert}, ct.PrecertLogEntryType, precertLeafTestTimestamp)
	_, errNoRealIssuer := ct.MerkleTreeLeafFromChain([]*x509.Certificate{env.preIssuedPrecert, env.preIssuer}, ct.PrecertLogEntryType, precertLeafTestTimestamp)
	if errNoIssuer == nil || errNoRealIssuer == nil {
		t.Fatalf("expected both short-chain builds to fail; got %v and %v", errNoIssuer, errNoRealIssuer)
	}
	if errNoIssuer.Error() == errNoRealIssuer.Error() {
		t.Errorf("short-chain failures are indistinguishable: both %q", errNoIssuer)
	}

	// A log key that is unrelated to the SCT signer must not verify.
	leaf, err := ct.MerkleTreeLeafFromChain([]*x509.Certificate{env.preIssuedPrecert, env.preIssuer, env.root}, ct.PrecertLogEntryType, precertLeafTestTimestamp)
	if err != nil {
		t.Fatalf("ct.MerkleTreeLeafFromChain()=nil,%v; want _,nil", err)
	}
	sct, _ := signLeafSCT(t, logKey, leaf)
	otherVerifier, err := ct.NewSignatureVerifier(mustECDSAKey(t).Public())
	if err != nil {
		t.Fatalf("ct.NewSignatureVerifier() failed: %v", err)
	}
	if err := otherVerifier.VerifySCTSignature(*sct, ct.LogEntry{Leaf: *leaf}); err == nil {
		t.Errorf("VerifySCTSignature with unrelated log key=nil; want error")
	}
}
