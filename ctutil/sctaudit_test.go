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

package ctutil_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/ctutil"
	"github.com/google/certificate-transparency-go/loglist3"
	"github.com/google/certificate-transparency-go/tls"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509/pkix"
)

// This file exercises AuditEmbeddedSCTs with certificates built from freshly
// generated keys: every SCT is signed over a real reconstructed precertificate
// leaf, so a "Verified" result reflects genuine signature material rather than
// a hard-coded vector.

const auditTestTimestamp = 0x1234567890

func mustAuditKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() failed: %v", err)
	}
	return key
}

func mustAuditCreateCert(t *testing.T, template, parent *x509.Certificate, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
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

func auditPubKeyDER(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKIXPublicKey() failed: %v", err)
	}
	return der
}

// auditEnv holds a root, an intermediate issuer, a leaf private key and the
// leaf template that all embedded-SCT fixtures are built from.
type auditEnv struct {
	root, issuer *x509.Certificate
	rootKey      *ecdsa.PrivateKey
	issuerKey    *ecdsa.PrivateKey
	leafKey      *ecdsa.PrivateKey
	leafTmpl     *x509.Certificate
}

func newAuditEnv(t *testing.T) *auditEnv {
	t.Helper()
	notBefore := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := notBefore.Add(90 * 24 * time.Hour)

	rootKey := mustAuditKey(t)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Audit Test Root CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter.AddDate(10, 0, 0),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04},
	}
	root := mustAuditCreateCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)

	issuerKey := mustAuditKey(t)
	issuerTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Audit Test Intermediate CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter.AddDate(5, 0, 0),
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          []byte{0x0a, 0x0b, 0x0c, 0x0d},
	}
	issuer := mustAuditCreateCert(t, issuerTmpl, root, &issuerKey.PublicKey, rootKey)

	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(0xc0ffee),
		Subject:            pkix.Name{CommonName: "audit leaf"},
		DNSNames:           []string{"audit.example.com"},
		NotBefore:          notBefore,
		NotAfter:           notAfter,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	return &auditEnv{
		root:      root,
		issuer:    issuer,
		rootKey:   rootKey,
		issuerKey: issuerKey,
		leafKey:   mustAuditKey(t),
		leafTmpl:  leafTmpl,
	}
}

// logFixture is a generated CT log with a usable key and its catalogue entry.
type logFixture struct {
	name  string
	key   *ecdsa.PrivateKey
	entry *loglist3.Log
	logID [sha256.Size]byte
}

func newLogFixture(t *testing.T, name string) *logFixture {
	t.Helper()
	key := mustAuditKey(t)
	der := auditPubKeyDER(t, key)
	id := sha256.Sum256(der)
	return &logFixture{
		name:  name,
		key:   key,
		logID: id,
		entry: &loglist3.Log{
			Description: name,
			LogID:       id[:],
			Key:         der,
			URL:         "https://" + strings.ReplaceAll(name, " ", "-") + ".example.com/",
			MMD:         86400,
		},
	}
}

func (l *logFixture) list() *loglist3.LogList {
	return &loglist3.LogList{
		Operators: []*loglist3.Operator{{
			Name: "audit test operator",
			Logs: []*loglist3.Log{l.entry},
		}},
	}
}

func auditLists(lists ...*loglist3.LogList) *loglist3.LogList {
	combined := &loglist3.LogList{}
	for _, ll := range lists {
		if ll == nil {
			continue
		}
		combined.Operators = append(combined.Operators, ll.Operators...)
	}
	return combined
}

// mintLeaf mints a final leaf certificate, signed by the real issuer, whose SCT
// extension carries raw. The other template fields are unchanged, so a
// certificate minted for any list has the same TBS once the SCT extension is
// removed.
func (e *auditEnv) mintLeaf(t *testing.T, raw [][]byte) *x509.Certificate {
	t.Helper()
	tmpl := *e.leafTmpl
	tmpl.SCTList = x509.SignedCertificateTimestampList{}
	for _, r := range raw {
		tmpl.SCTList.SCTList = append(tmpl.SCTList.SCTList, x509.SerializedSCT{Val: append([]byte(nil), r...)})
	}
	return mustAuditCreateCert(t, &tmpl, e.issuer, &e.leafKey.PublicKey, e.issuerKey)
}

// signEmbeddedSCT produces an SCT over the precertificate leaf rebuilt from a
// final certificate for this template and its issuer, exactly as a log would
// sign it.
func (e *auditEnv) signEmbeddedSCT(t *testing.T, log *logFixture, timestamp uint64) *ct.SignedCertificateTimestamp {
	t.Helper()
	// The leaf rebuild strips the SCT extension from the certificate's TBS,
	// so any syntactically valid list can stand in here; the resulting TBS is
	// the same for every certificate built from this template.
	buildCert := e.mintLeaf(t, [][]byte{{0x00}})
	leaf, err := ct.MerkleTreeLeafForEmbeddedSCT([]*x509.Certificate{buildCert, e.issuer}, timestamp)
	if err != nil {
		t.Fatalf("ct.MerkleTreeLeafForEmbeddedSCT() failed: %v", err)
	}
	sct := &ct.SignedCertificateTimestamp{
		SCTVersion: ct.V1,
		LogID:      ct.LogID{KeyID: log.logID},
		Timestamp:  timestamp,
		Extensions: ct.CTExtensions{},
	}
	data, err := ct.SerializeSCTSignatureInput(*sct, ct.LogEntry{Leaf: *leaf})
	if err != nil {
		t.Fatalf("ct.SerializeSCTSignatureInput() failed: %v", err)
	}
	ds, err := tls.CreateSignature(*log.key, tls.SHA256, data)
	if err != nil {
		t.Fatalf("tls.CreateSignature() failed: %v", err)
	}
	sct.Signature = ct.DigitallySigned(ds)
	return sct
}

// rawSCTs marshals SCTs into their TLS-encoded list entries.
func rawSCTs(t *testing.T, scts ...*ct.SignedCertificateTimestamp) [][]byte {
	t.Helper()
	out := make([][]byte, len(scts))
	for i, sct := range scts {
		raw, err := tls.Marshal(*sct)
		if err != nil {
			t.Fatalf("tls.Marshal(SCT[%d]) failed: %v", i, err)
		}
		out[i] = raw
	}
	return out
}

func (e *auditEnv) chain(leaf *x509.Certificate) []*x509.Certificate {
	return []*x509.Certificate{leaf, e.issuer, e.root}
}

func (e *auditEnv) goodSCT(t *testing.T, log *logFixture) *ct.SignedCertificateTimestamp {
	t.Helper()
	return e.signEmbeddedSCT(t, log, auditTestTimestamp)
}

func TestAuditEmbeddedSCTsAllVerified(t *testing.T) {
	env := newAuditEnv(t)
	logA := newLogFixture(t, "log A")

	raw := rawSCTs(t, env.goodSCT(t, logA))
	cert := env.mintLeaf(t, raw)

	report, err := ctutil.AuditEmbeddedSCTs(cert, env.chain(cert), logA.list())
	if err != nil {
		t.Fatalf("AuditEmbeddedSCTs() error = %v, want nil", err)
	}
	if !report.HasSCTExtension {
		t.Fatal("HasSCTExtension = false, want true")
	}
	if len(report.Results) != 1 {
		t.Fatalf("len(Results) = %d, want 1", len(report.Results))
	}
	res := report.Results[0]
	if res.Index != 0 {
		t.Errorf("Index = %d, want 0", res.Index)
	}
	if res.Verdict != ctutil.SCTVerified {
		t.Fatalf("Verdict = %v (%v), want Verified", res.Verdict, res.Err)
	}
	if !res.SignatureChecked || !res.SignatureValid {
		t.Errorf("SignatureChecked=%v SignatureValid=%v, want both true", res.SignatureChecked, res.SignatureValid)
	}
	if !res.LeafBuilt {
		t.Error("LeafBuilt = false, want true")
	}
	if res.Log == nil || res.Log.Description != logA.name {
		t.Errorf("Log = %v, want %q", res.Log, logA.name)
	}
	if !strings.Contains(res.LogMatchBasis, "SHA-256") {
		t.Errorf("LogMatchBasis = %q, want it to cite the hashed key", res.LogMatchBasis)
	}
	if len(res.EvidenceGaps) != 0 {
		t.Errorf("EvidenceGaps = %v, want none", res.EvidenceGaps)
	}
	if !bytes.Equal(res.Raw, raw[0]) {
		t.Errorf("Raw entry not preserved")
	}
	if res.DuplicateOf != -1 {
		t.Errorf("DuplicateOf = %d, want -1", res.DuplicateOf)
	}
	// The signed input must be reproducible from the reported material.
	leaf, err := ct.MerkleTreeLeafForEmbeddedSCT(env.chain(cert), res.SCT.Timestamp)
	if err != nil {
		t.Fatalf("rebuild leaf failed: %v", err)
	}
	gotInput, err := ct.SerializeSCTSignatureInput(*res.SCT, ct.LogEntry{Leaf: *leaf})
	if err != nil {
		t.Fatalf("SerializeSCTSignatureInput() failed: %v", err)
	}
	if !bytes.Equal(gotInput, res.SignedInput) {
		t.Errorf("SignedInput does not match the SCT over the rebuilt leaf")
	}
	if !report.AllVerified() || report.VerifiedCount() != 1 || report.EvidenceGapCount() != 0 {
		t.Errorf("summary = AllVerified:%v Verified:%d Gaps:%d, want true/1/0", report.AllVerified(), report.VerifiedCount(), report.EvidenceGapCount())
	}
	if report.InclusionVerified || report.ChainTrustVerified {
		t.Error("report claims inclusion or chain trust that was never checked")
	}
}

func TestAuditEmbeddedSCTsMixedResultsRetainOrder(t *testing.T) {
	env := newAuditEnv(t)
	logA := newLogFixture(t, "log A")

	good := env.goodSCT(t, logA)
	// A signature for log A's key over the same leaf, corrupted afterwards.
	tampered := env.goodSCT(t, logA)
	tampered.Signature.Signature[0] ^= 0xff
	// An SCT whose log ID is not in the catalogue at all.
	unknownLog := env.signEmbeddedSCT(t, newLogFixture(t, "log Z (absent)"), auditTestTimestamp+1)
	// Bytes that cannot decode as an SCT.
	malformed := []byte{0xde, 0xad, 0xbe, 0xef}

	raw := [][]byte{
		rawSCTs(t, good)[0],
		rawSCTs(t, tampered)[0],
		rawSCTs(t, unknownLog)[0],
		malformed,
	}
	cert := env.mintLeaf(t, raw)

	report, err := ctutil.AuditEmbeddedSCTs(cert, env.chain(cert), logA.list())
	if err != nil {
		t.Fatalf("AuditEmbeddedSCTs() error = %v, want nil", err)
	}
	if len(report.Results) != 4 {
		t.Fatalf("len(Results) = %d, want 4", len(report.Results))
	}

	want := []ctutil.SCTAuditVerdict{
		ctutil.SCTVerified,
		ctutil.SCTSignatureInvalid,
		ctutil.SCTUnknownLog,
		ctutil.SCTMalformed,
	}
	for i, res := range report.Results {
		if res.Index != i {
			t.Errorf("Results[%d].Index = %d, want %d", i, res.Index, i)
		}
		if !bytes.Equal(res.Raw, raw[i]) {
			t.Errorf("Results[%d].Raw not preserved", i)
		}
		if res.Verdict != want[i] {
			t.Errorf("Results[%d].Verdict = %v, want %v (err=%v)", i, res.Verdict, want[i], res.Err)
		}
	}
	// The verified entry must not be suppressed by the failures around it.
	if report.VerifiedCount() != 1 {
		t.Errorf("VerifiedCount = %d, want 1", report.VerifiedCount())
	}
	if report.AllVerified() {
		t.Error("AllVerified = true, want false for a mixed list")
	}
	// Definitive negative signature result, not an evidence gap.
	if res := report.Results[1]; !res.SignatureChecked || res.SignatureValid {
		t.Errorf("tampered entry SignatureChecked=%v SignatureValid=%v, want true/false", res.SignatureChecked, res.SignatureValid)
	}
	if res := report.Results[1]; len(res.EvidenceGaps) != 0 {
		t.Errorf("tampered entry EvidenceGaps = %v, want none (definitive result)", res.EvidenceGaps)
	}
	// Unknown log: a recorded gap, SCT decoded and its log ID visible.
	if res := report.Results[2]; !res.HasLogID || len(res.EvidenceGaps) == 0 || res.Log != nil {
		t.Errorf("unknown-log entry HasLogID=%v Log=%v EvidenceGaps=%v, want identified ID, no log, non-empty gaps", res.HasLogID, res.Log, res.EvidenceGaps)
	}
	// Malformed: no SCT and a recorded gap.
	if res := report.Results[3]; res.SCT != nil || len(res.EvidenceGaps) == 0 {
		t.Errorf("malformed entry SCT=%v EvidenceGaps=%v, want nil SCT and non-empty gaps", res.SCT, res.EvidenceGaps)
	}
	if got := report.EvidenceGapCount(); got != 2 {
		t.Errorf("EvidenceGapCount = %d, want 2", got)
	}
}

func TestAuditEmbeddedSCTsDuplicateProvenance(t *testing.T) {
	env := newAuditEnv(t)
	logA := newLogFixture(t, "log A")
	a := rawSCTs(t, env.goodSCT(t, logA))[0]
	// Same bytes repeated; then a different timestamp; then the first again.
	b := rawSCTs(t, env.signEmbeddedSCT(t, logA, auditTestTimestamp+1))[0]
	raw := [][]byte{a, b, a, a}
	cert := env.mintLeaf(t, raw)

	report, err := ctutil.AuditEmbeddedSCTs(cert, env.chain(cert), logA.list())
	if err != nil {
		t.Fatalf("AuditEmbeddedSCTs() error = %v, want nil", err)
	}
	wantDup := []int{-1, -1, 0, 0}
	for i, res := range report.Results {
		if res.DuplicateOf != wantDup[i] {
			t.Errorf("Results[%d].DuplicateOf = %d, want %d", i, res.DuplicateOf, wantDup[i])
		}
		// A duplicate is fully audited, not merely reported.
		if res.Verdict != ctutil.SCTVerified {
			t.Errorf("Results[%d].Verdict = %v, want Verified", i, res.Verdict)
		}
	}
	// Entries a, a share one commitment; b covers a different timestamp and
	// therefore a different commitment.
	groups := report.RepeatedCommitments()
	if len(groups) != 1 {
		t.Fatalf("len(RepeatedCommitments()) = %d, want 1", len(groups))
	}
	if want := []int{0, 2, 3}; fmt.Sprint(groups[0].Indices) != fmt.Sprint(want) {
		t.Errorf("commitment group indices = %v, want %v", groups[0].Indices, want)
	}
	if groups[0].LeafHash != report.Results[0].LeafHash {
		t.Errorf("group leaf hash does not match the entry's leaf hash")
	}
}

func TestAuditEmbeddedSCTsMissingIssuer(t *testing.T) {
	env := newAuditEnv(t)
	logA := newLogFixture(t, "log A")
	raw := rawSCTs(t, env.goodSCT(t, logA))
	cert := env.mintLeaf(t, raw)

	// No chain: the leaf cannot be rebuilt. The entry is identifiable but not
	// checkable, which is an evidence gap.
	report, err := ctutil.AuditEmbeddedSCTs(cert, nil, logA.list())
	if err != nil {
		t.Fatalf("AuditEmbeddedSCTs() error = %v, want nil", err)
	}
	if report.Issuer != nil || report.IssuerSource != "none" {
		t.Errorf("Issuer=%v IssuerSource=%q, want nil/none", report.Issuer, report.IssuerSource)
	}
	res := report.Results[0]
	if res.Verdict != ctutil.SCTNotVerifiable {
		t.Errorf("Verdict = %v, want NotVerifiable", res.Verdict)
	}
	if res.LeafBuilt || res.SignatureChecked {
		t.Errorf("LeafBuilt=%v SignatureChecked=%v, want false/false", res.LeafBuilt, res.SignatureChecked)
	}
	if res.SCT == nil || !res.HasLogID {
		t.Errorf("the SCT itself should still be decoded and its log identified")
	}
	if len(res.EvidenceGaps) == 0 {
		t.Error("EvidenceGaps empty, want a missing-issuer gap")
	}
	if !strings.Contains(strings.Join(res.EvidenceGaps, " "), "issuer") {
		t.Errorf("EvidenceGaps = %v, want it to mention the missing issuer", res.EvidenceGaps)
	}
}

func TestAuditEmbeddedSCTsNoEmbeddedSCTs(t *testing.T) {
	env := newAuditEnv(t)
	// Final certificate with no SCT extension.
	cert := mustAuditCreateCert(t, env.leafTmpl, env.issuer, &env.leafKey.PublicKey, env.issuerKey)

	report, err := ctutil.AuditEmbeddedSCTs(cert, env.chain(cert), nil)
	if err != nil {
		t.Fatalf("AuditEmbeddedSCTs() error = %v, want nil", err)
	}
	if report.HasSCTExtension {
		t.Error("HasSCTExtension = true, want false")
	}
	if len(report.Results) != 0 {
		t.Errorf("len(Results) = %d, want 0", len(report.Results))
	}
	if report.AllVerified() {
		t.Error("AllVerified = true, want false when there are no SCTs")
	}
}

func TestAuditEmbeddedSCTsUndecodableList(t *testing.T) {
	env := newAuditEnv(t)
	// The certificate parser populates SCTList for a well-formed extension.
	// Simulate a certificate whose extension contents could not be decoded by
	// clearing the parsed list and leaving undecodable raw bytes behind, which
	// is the shape the auditor must report as an enumeration failure.
	cert := env.mintLeaf(t, rawSCTs(t, env.goodSCT(t, newLogFixture(t, "log A"))))
	corrupted := *cert
	corrupted.SCTList = x509.SignedCertificateTimestampList{}
	corrupted.RawSCT = []byte{0x00}

	report, err := ctutil.AuditEmbeddedSCTs(&corrupted, env.chain(&corrupted), nil)
	if err == nil {
		t.Fatalf("AuditEmbeddedSCTs() error = nil, want an enumeration error")
	}
	if report == nil {
		t.Fatal("AuditEmbeddedSCTs() returned a nil report alongside an error")
	}
	if !report.HasSCTExtension {
		t.Error("HasSCTExtension = false, want true")
	}
	if report.SCTListErr == nil {
		t.Error("SCTListErr = nil, want the enumeration failure recorded")
	}
	if report.RawSCTDigest == ([sha256.Size]byte{}) {
		t.Error("RawSCTDigest not retained")
	}
	if len(report.Results) != 0 {
		t.Errorf("len(Results) = %d, want 0 when the list cannot be enumerated", len(report.Results))
	}
}

func TestAuditEmbeddedSCTsUnknownLogUsesNoKey(t *testing.T) {
	env := newAuditEnv(t)
	logA := newLogFixture(t, "log A")
	// Catalogue entry keyed by a *different* log's ID must not match.
	other := newLogFixture(t, "log B")
	cert := env.mintLeaf(t, rawSCTs(t, env.goodSCT(t, logA)))

	report, err := ctutil.AuditEmbeddedSCTs(cert, env.chain(cert), other.list())
	if err != nil {
		t.Fatalf("AuditEmbeddedSCTs() error = %v, want nil", err)
	}
	if len(report.Results) != 1 {
		t.Fatalf("len(Results) = %d, want 1", len(report.Results))
	}
	res := report.Results[0]
	if res.Verdict != ctutil.SCTUnknownLog {
		t.Errorf("Verdict = %v, want UnknownLog", res.Verdict)
	}
	if res.Log != nil {
		t.Errorf("Log = %v, want nil for an absent log ID", res.Log)
	}
	if res.SignatureChecked {
		t.Error("SignatureChecked = true, want false when no log key matches")
	}
}

func TestAuditEmbeddedSCTsSignatureBindsToTimestamp(t *testing.T) {
	env := newAuditEnv(t)
	logA := newLogFixture(t, "log A")

	// Sign over the leaf at one timestamp, then change the SCT's timestamp so
	// the signed bytes no longer match the leaf the entry now claims. The log
	// is known and the leaf rebuilds, so this is a definitive negative result,
	// not a gap.
	sct := env.goodSCT(t, logA)
	sct.Timestamp = auditTestTimestamp + 5
	cert := env.mintLeaf(t, rawSCTs(t, sct))

	report, err := ctutil.AuditEmbeddedSCTs(cert, env.chain(cert), logA.list())
	if err != nil {
		t.Fatalf("AuditEmbeddedSCTs() error = %v, want nil", err)
	}
	res := report.Results[0]
	if res.Verdict != ctutil.SCTSignatureInvalid {
		t.Errorf("Verdict = %v (%v), want SignatureInvalid", res.Verdict, res.Err)
	}
	if !res.SignatureChecked || res.SignatureValid {
		t.Errorf("SignatureChecked=%v SignatureValid=%v, want true/false", res.SignatureChecked, res.SignatureValid)
	}
	if res.Log == nil || res.Log.Description != logA.name {
		t.Errorf("Log = %v, want the identified log %q", res.Log, logA.name)
	}
	if len(res.EvidenceGaps) != 0 {
		t.Errorf("EvidenceGaps = %v, want none for a definitive negative verdict", res.EvidenceGaps)
	}
}

func TestAuditEmbeddedSCTsNilCertificate(t *testing.T) {
	if _, err := ctutil.AuditEmbeddedSCTs(nil, nil, nil); err == nil {
		t.Fatal("AuditEmbeddedSCTs(nil) error = nil, want an error")
	}
}

func TestAuditEmbeddedSCTsVerdictString(t *testing.T) {
	cases := map[ctutil.SCTAuditVerdict]string{
		ctutil.SCTVerified:         "Verified",
		ctutil.SCTSignatureInvalid: "SignatureInvalid",
		ctutil.SCTUnknownLog:       "UnknownLog",
		ctutil.SCTMalformed:        "Malformed",
		ctutil.SCTNotVerifiable:    "NotVerifiable",
	}
	for verdict, want := range cases {
		if got := verdict.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", int(verdict), got, want)
		}
	}
	if got := ctutil.SCTAuditVerdict(99).String(); got == "" {
		t.Error("unknown verdict String() is empty")
	}
}
