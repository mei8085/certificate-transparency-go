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

package ctutil

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/loglist3"
	"github.com/google/certificate-transparency-go/tls"
	"github.com/google/certificate-transparency-go/x509"
)

// SCTAuditVerdict is the conclusion reached for a single embedded SCT.
//
// A verdict is derived only from the bytes carried by that SCT entry: its
// decoded log identity, the reconstructed precertificate Merkle leaf, and the
// signature actually present in the entry. A verdict never combines entries,
// so one undecidable or failing entry cannot suppress the conclusions for the
// other entries in the same certificate.
type SCTAuditVerdict int

const (
	// SCTVerified means the entry was decoded, its log ID matched a log in the
	// supplied catalogue, the precertificate leaf was reconstructed, and the
	// signature carried by the entry verified with that log's public key.
	SCTVerified SCTAuditVerdict = iota
	// SCTSignatureInvalid means the entry and its log could be identified and
	// the leaf could be reconstructed, but the entry's signature did not verify
	// with the matched log's public key. This is a definitive negative result
	// about the supplied signature material, not a missing piece of evidence.
	SCTSignatureInvalid
	// SCTUnknownLog means the entry decoded, but its claimed log ID (the
	// SHA-256 hash of a log's public key) does not match any log in the
	// supplied catalogue. The signature cannot be attributed to a known key;
	// this is an explicit evidence gap, not a verification failure.
	SCTUnknownLog
	// SCTMalformed means the entry bytes could not be decoded as a
	// SignedCertificateTimestamp. No log identity or signature is available
	// for it; this is an explicit evidence gap.
	SCTMalformed
	// SCTNotVerifiable means the entry decoded and its log identity was known,
	// but there was not enough material to reach a signature conclusion (for
	// example a missing issuer certificate for the leaf, an unusable log key,
	// or an unsupported SCT version). This is an evidence gap, not a negative
	// signature verdict.
	SCTNotVerifiable
)

// String returns a stable, human-readable name for the verdict.
func (v SCTAuditVerdict) String() string {
	switch v {
	case SCTVerified:
		return "Verified"
	case SCTSignatureInvalid:
		return "SignatureInvalid"
	case SCTUnknownLog:
		return "UnknownLog"
	case SCTMalformed:
		return "Malformed"
	case SCTNotVerifiable:
		return "NotVerifiable"
	default:
		return fmt.Sprintf("Unknown(%d)", int(v))
	}
}

// EmbeddedSCTResult records the audit of one entry of the certificate's
// embedded SCT list. Results are produced for every list entry, in the
// entry's original order, including entries that could not be decoded or
// attributed to a log.
//
// The result exposes the evidence behind its verdict: the exact list entry
// bytes, the decoded SCT (including the actual signature), the matched log and
// the basis of that match, and the hash of the reconstructed precertificate
// leaf that the signature was checked against.
type EmbeddedSCTResult struct {
	// Index is the zero-based position of this entry in the certificate's
	// embedded SCT list. It is retained even when the entry is undecodable, so
	// callers can map every result back to its original place in the
	// certificate.
	Index int
	// Raw is the exact, unmodified TLS-encoded SCT entry from the certificate.
	Raw []byte
	// RawDigest is SHA-256 over Raw. It identifies the entry even when the
	// entry cannot be decoded, and groups byte-identical repetitions.
	RawDigest [sha256.Size]byte

	// SCT is the decoded entry, or nil if the entry was malformed.
	SCT *ct.SignedCertificateTimestamp
	// LogID is the log identity claimed by the entry, copied from the decoded
	// SCT. It is only meaningful when HasLogID is true.
	LogID    [sha256.Size]byte
	HasLogID bool

	// Log is the catalogue entry matched by LogID, or nil if no log in the
	// supplied catalogue has that identity.
	Log *loglist3.Log
	// LogMatchBasis records how Log was matched. It is empty when no log was
	// matched. Matching is always anchored in the SCT's claimed log ID; the
	// value states whether the identity came from hashing the catalogue
	// entry's public key or from its log_id field (and notes catalogue
	// entries that share the identity).
	LogMatchBasis string

	// LeafBuilt reports whether the precertificate Merkle leaf that the SCT
	// signs was reconstructed from the certificate and its issuer.
	LeafBuilt bool
	// LeafHash is the RFC 6962 hash of the reconstructed leaf, or the zero
	// value when LeafBuilt is false. It identifies the commitment the
	// signature was evaluated against.
	LeafHash [sha256.Size]byte
	// SignedInput is the exact TLS-encoded CertificateTimestamp that the
	// signature covers, or nil when the leaf or SCT version was unavailable.
	// Callers can use it to re-verify the signature independently.
	SignedInput []byte

	// SignatureChecked reports whether the entry's signature was evaluated
	// against a matched log key.
	SignatureChecked bool
	// SignatureValid reports the outcome when SignatureChecked is true.
	SignatureValid bool

	// Verdict is the overall conclusion for this entry. Its precedence is:
	// SCTMalformed, then SCTUnknownLog, then SCTNotVerifiable, then
	// SCTSignatureInvalid, then SCTVerified.
	Verdict SCTAuditVerdict

	// EvidenceGaps lists, in human-readable form, the evidence that was
	// missing for this entry (for example an unknown log identity or a
	// missing issuer). It is empty when the verdict is backed by definitive
	// material, including SCTSignatureInvalid.
	EvidenceGaps []string
	// Err carries the concrete error behind a gap or a negative signature
	// verdict. It is nil for SCTVerified and may be non-nil together with
	// SCTUnknownLog or SCTNotVerifiable.
	Err error

	// DuplicateOf is the index of an earlier entry whose bytes are identical
	// to this one, or -1 if this is the first occurrence. Byte-identical
	// repetitions are still audited in full; the field only records their
	// provenance.
	DuplicateOf int
}

// SCTCommitmentGroup identifies the entries that report the same
// precertificate commitment. Different SCTs can cover the same commitment
// (for example a replayed SCT, or signatures from different logs over the
// same timestamp and leaf); the group keeps every source position visible.
type SCTCommitmentGroup struct {
	// LeafHash is the RFC 6962 Merkle leaf hash shared by the entries.
	LeafHash [sha256.Size]byte
	// Indices lists the original list positions of the entries reporting this
	// commitment, in ascending order.
	Indices []int
}

// SCTAuditReport is the complete, per-entry audit of a certificate's
// embedded SCT list.
//
// It establishes only what the supplied signature material supports: for each
// entry, whether a known log's key validates the SCT over the precertificate
// leaf reconstructed from the certificate and its issuer. It deliberately
// does not validate the certificate chain and does not check inclusion: no
// STH or Merkle inclusion proof is fetched or verified, so a verified entry
// must not be read as "the certificate chain is trusted" or "the log has
// honoured its inclusion promise". The InclusionVerified and
// ChainTrustVerified fields are always false and exist to make that scope
// explicit.
type SCTAuditReport struct {
	// Certificate is the certificate whose embedded SCT list was audited.
	Certificate *x509.Certificate
	// Results holds one result per embedded SCT list entry, in original order.
	Results []EmbeddedSCTResult

	// HasSCTExtension reports whether the certificate carries a CT SCT
	// extension at all.
	HasSCTExtension bool
	// RawSCTDigest is SHA-256 over the raw extension contents, or the zero
	// value when the certificate has no SCT extension. It is retained even
	// when the extension contents cannot be decoded.
	RawSCTDigest [sha256.Size]byte
	// SCTListErr is non-nil when the SCT extension exists but its TLS-encoded
	// list could not be decoded, so the individual entries could not be
	// enumerated.
	SCTListErr error

	// Issuer is the certificate that was used to reconstruct the
	// precertificate leaf, or nil if no issuer could be found.
	Issuer *x509.Certificate
	// IssuerSource records how Issuer was identified (for example
	// "chain[1]"), or "none" when no issuer was available.
	IssuerSource string

	// InclusionVerified is always false: this audit does not fetch or verify
	// an STH or an inclusion proof, so it makes no claim that the log has
	// included the commitment in its tree.
	InclusionVerified bool
	// ChainTrustVerified is always false: the issuer is used only as material
	// for rebuilding the precertificate leaf. No certificate path validation
	// or trust assessment is performed.
	ChainTrustVerified bool
}

// VerifiedCount returns the number of entries whose signature verified.
func (r *SCTAuditReport) VerifiedCount() int {
	if r == nil {
		return 0
	}
	count := 0
	for _, res := range r.Results {
		if res.Verdict == SCTVerified {
			count++
		}
	}
	return count
}

// EvidenceGapCount returns the number of entries with at least one missing
// piece of evidence. Definitive negative signature verdicts are not gaps.
func (r *SCTAuditReport) EvidenceGapCount() int {
	if r == nil {
		return 0
	}
	count := 0
	for _, res := range r.Results {
		if len(res.EvidenceGaps) > 0 {
			count++
		}
	}
	return count
}

// AllVerified reports whether there is at least one entry and every entry's
// signature verified. A certificate with no embedded SCTs is not "all
// verified"; inspect HasSCTExtension and Results to distinguish that case.
func (r *SCTAuditReport) AllVerified() bool {
	if r == nil || len(r.Results) == 0 {
		return false
	}
	for _, res := range r.Results {
		if res.Verdict != SCTVerified {
			return false
		}
	}
	return true
}

// RepeatedCommitments returns the groups of entries that share a reconstructed
// precertificate leaf hash. Groups with a single entry are omitted. Each group
// retains all original positions, so repeated commitments stay traceable to
// every place they occur in the certificate.
func (r *SCTAuditReport) RepeatedCommitments() []SCTCommitmentGroup {
	if r == nil {
		return nil
	}
	byHash := make(map[[sha256.Size]byte][]int)
	var order [][sha256.Size]byte
	for _, res := range r.Results {
		if !res.LeafBuilt {
			// Entries without a reconstructed leaf report no shared
			// commitment; grouping them would invent a relation.
			continue
		}
		indices, ok := byHash[res.LeafHash]
		if !ok {
			order = append(order, res.LeafHash)
		}
		byHash[res.LeafHash] = append(indices, res.Index)
	}
	var groups []SCTCommitmentGroup
	for _, hash := range order {
		indices := byHash[hash]
		if len(indices) < 2 {
			continue
		}
		groups = append(groups, SCTCommitmentGroup{
			LeafHash: hash,
			Indices:  indices,
		})
	}
	return groups
}

// AuditEmbeddedSCTs audits every SCT embedded in cert, one result per list
// entry, preserving each entry's position in the certificate.
//
// The chain is searched for the certificate that issued cert; that certificate
// is used to rebuild the precertificate Merkle leaf for each embedded SCT (see
// ct.MerkleTreeLeafForEmbeddedSCT). It may be nil or empty: leaf rebuilding
// then fails and each decodable entry is reported as SCTNotVerifiable with an
// explicit evidence gap, while malformed and unknown-log entries keep their own
// verdicts.
//
// Logs are matched by the SCT's log ID, i.e. the SHA-256 hash of the log's
// public key (RFC 6962 s3.2). The catalogue's key material is hashed for this
// comparison; its log_id field is used only when no public key is available,
// and the report records which basis applied. ll may be nil, in which case no
// log is known.
//
// The returned report is always complete for the entries that could be
// enumerated, even when some entries fail or lack evidence. The error return
// is reserved for structural problems that prevent enumeration of the list
// (for example SCT extension contents that are not a valid TLS-encoded SCT
// list); in that case the report still carries the extension digest and the
// cause.
//
// This function performs no network access, no certificate chain validation
// and no inclusion checking.
func AuditEmbeddedSCTs(cert *x509.Certificate, chain []*x509.Certificate, ll *loglist3.LogList) (*SCTAuditReport, error) {
	if cert == nil {
		return nil, errors.New("ctutil: cannot audit embedded SCTs of a nil certificate")
	}

	report := &SCTAuditReport{
		Certificate:        cert,
		IssuerSource:       "none",
		InclusionVerified:  false,
		ChainTrustVerified: false,
	}

	entries, rawList, hasExtension, err := embeddedSCTEntries(cert)
	report.HasSCTExtension = hasExtension
	if len(rawList) > 0 {
		report.RawSCTDigest = sha256.Sum256(rawList)
	}
	if err != nil {
		report.SCTListErr = err
		return report, err
	}
	if len(entries) == 0 {
		return report, nil
	}

	issuer, source := findEmbeddedSCTIssuer(cert, chain)
	report.Issuer = issuer
	report.IssuerSource = source
	if issuer == nil {
		report.IssuerSource = "none"
	}

	logsByID := indexAuditLogs(ll)

	// Track the first occurrence of each raw entry so repeats keep their
	// provenance without affecting their own audit.
	firstByDigest := make(map[[sha256.Size]byte]int)
	report.Results = make([]EmbeddedSCTResult, 0, len(entries))

	for i, entry := range entries {
		res := auditEmbeddedSCTEntry(i, entry, cert, issuer, logsByID)
		if prev, ok := firstByDigest[res.RawDigest]; ok && bytes.Equal(entries[prev], entry) {
			res.DuplicateOf = prev
		} else if !ok {
			firstByDigest[res.RawDigest] = i
		}
		report.Results = append(report.Results, res)
	}

	return report, nil
}

// embeddedSCTEntries returns the certificate's raw embedded SCT entries in
// their original order. It falls back to decoding the raw extension when the
// certificate parser could not populate SCTList (for example because the
// certificate carried non-fatal parsing errors).
func embeddedSCTEntries(cert *x509.Certificate) (entries [][]byte, rawList []byte, hasExtension bool, err error) {
	hasExtension = len(cert.SCTList.SCTList) > 0 || len(cert.RawSCT) > 0
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(x509.OIDExtensionCTSCT) {
			hasExtension = true
			break
		}
	}
	if !hasExtension {
		return nil, nil, false, nil
	}

	rawList = cert.RawSCT
	if len(cert.SCTList.SCTList) > 0 {
		entries = make([][]byte, len(cert.SCTList.SCTList))
		for i, sctData := range cert.SCTList.SCTList {
			entries[i] = append([]byte(nil), sctData.Val...)
		}
		if len(rawList) == 0 {
			encoded, marshalErr := tls.Marshal(cert.SCTList)
			if marshalErr != nil {
				return nil, rawList, true, fmt.Errorf("ctutil: failed to re-encode embedded SCT list: %v", marshalErr)
			}
			rawList = encoded
		}
		return entries, rawList, true, nil
	}

	// The certificate parser did not yield a decoded list; try the raw
	// extension bytes directly so that the gap can be reported explicitly.
	if len(rawList) == 0 {
		return nil, nil, true, errors.New("ctutil: certificate has a CT SCT extension but no extension contents")
	}
	var list x509.SignedCertificateTimestampList
	if rest, decodeErr := tls.Unmarshal(rawList, &list); decodeErr != nil {
		return nil, rawList, true, fmt.Errorf("ctutil: failed to decode embedded SCT list: %v", decodeErr)
	} else if len(rest) != 0 {
		return nil, rawList, true, fmt.Errorf("ctutil: trailing data (%d bytes) after embedded SCT list", len(rest))
	}
	if len(list.SCTList) == 0 {
		return nil, rawList, true, errors.New("ctutil: embedded SCT list contains no entries")
	}
	entries = make([][]byte, len(list.SCTList))
	for i, sctData := range list.SCTList {
		entries[i] = append([]byte(nil), sctData.Val...)
	}
	return entries, rawList, true, nil
}

// findEmbeddedSCTIssuer locates the certificate in chain that issued cert. The
// match requires both the issuer name and a valid signature over cert, so a
// merely similar certificate is never used as leaf-building material.
func findEmbeddedSCTIssuer(cert *x509.Certificate, chain []*x509.Certificate) (*x509.Certificate, string) {
	for i, candidate := range chain {
		if candidate == nil || bytes.Equal(candidate.Raw, cert.Raw) {
			continue
		}
		if !bytes.Equal(candidate.RawSubject, cert.RawIssuer) {
			continue
		}
		if err := candidate.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
			continue
		}
		return candidate, fmt.Sprintf("chain[%d]", i)
	}
	return nil, "none"
}

// auditLog is one catalogue log, indexed by the SHA-256 hash of its public key.
type auditLog struct {
	log      *loglist3.Log
	basis    string
	verifier *ct.SignatureVerifier
	keyErr   error
}

// indexAuditLogs builds the log-identity index. The identity is the SHA-256
// hash of the log's public key, which is exactly the value carried in an SCT's
// LogID (RFC 6962 s3.2). If a catalogue entry has no public key, its log_id
// field is used instead and the basis records that the key material was
// missing.
func indexAuditLogs(ll *loglist3.LogList) map[[sha256.Size]byte][]*auditLog {
	result := make(map[[sha256.Size]byte][]*auditLog)
	if ll == nil {
		return result
	}
	for _, operator := range ll.Operators {
		if operator == nil {
			continue
		}
		for _, log := range operator.Logs {
			if log == nil {
				continue
			}
			entry := &auditLog{log: log}
			var id [sha256.Size]byte
			switch {
			case len(log.Key) > 0:
				id = sha256.Sum256(log.Key)
				entry.basis = "SHA-256 of log public key"
				pubKey, err := x509.ParsePKIXPublicKey(log.Key)
				if err != nil {
					entry.keyErr = fmt.Errorf("ctutil: failed to parse public key for log %q: %v", log.Description, err)
				} else {
					entry.verifier, entry.keyErr = ct.NewSignatureVerifier(pubKey)
					if entry.keyErr != nil {
						entry.keyErr = fmt.Errorf("ctutil: failed to build signature verifier for log %q: %v", log.Description, entry.keyErr)
					}
				}
				if len(log.LogID) > 0 && !bytes.Equal(log.LogID, id[:]) {
					entry.basis += "; catalog log_id does not match the hashed key"
				}
			case len(log.LogID) == sha256.Size:
				copy(id[:], log.LogID)
				entry.basis = "log_id field (catalog entry has no public key)"
				entry.keyErr = fmt.Errorf("ctutil: log %q has no public key to verify against", log.Description)
			default:
				continue
			}
			result[id] = append(result[id], entry)
		}
	}
	return result
}

// auditEmbeddedSCTEntry reaches a verdict for a single list entry using only
// that entry's bytes and the leaf reconstructed for it.
func auditEmbeddedSCTEntry(index int, raw []byte, cert, issuer *x509.Certificate, logsByID map[[sha256.Size]byte][]*auditLog) EmbeddedSCTResult {
	res := EmbeddedSCTResult{
		Index:       index,
		Raw:         append([]byte(nil), raw...),
		RawDigest:   sha256.Sum256(raw),
		DuplicateOf: -1,
	}

	var sct ct.SignedCertificateTimestamp
	rest, err := tls.Unmarshal(raw, &sct)
	if err != nil {
		res.Verdict = SCTMalformed
		res.Err = fmt.Errorf("ctutil: failed to decode embedded SCT[%d]: %v", index, err)
		res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] bytes are not a decodable SignedCertificateTimestamp", index))
		return res
	}
	if len(rest) != 0 {
		res.Verdict = SCTMalformed
		res.Err = fmt.Errorf("ctutil: embedded SCT[%d] has %d trailing bytes", index, len(rest))
		res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] has trailing data after the SignedCertificateTimestamp", index))
		return res
	}

	sctCopy := sct
	res.SCT = &sctCopy
	res.LogID = sct.LogID.KeyID
	res.HasLogID = true

	// Reconstruct the precertificate leaf the SCT covers: this depends only
	// on the certificate and issuer, not on the SCT's signature.
	var leaf *ct.MerkleTreeLeaf
	if issuer == nil {
		res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] cannot be checked: no issuer certificate available to reconstruct the precertificate leaf", index))
	} else {
		leaf, err = ct.MerkleTreeLeafForEmbeddedSCT([]*x509.Certificate{cert, issuer}, sct.Timestamp)
		if err != nil {
			res.Err = fmt.Errorf("ctutil: failed to rebuild precertificate leaf for embedded SCT[%d]: %v", index, err)
			res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] cannot be checked: the precertificate leaf could not be rebuilt (%v)", index, err))
		} else {
			res.LeafBuilt = true
			hash, hashErr := ct.LeafHashForLeaf(leaf)
			if hashErr != nil {
				res.LeafBuilt = false
				res.Err = fmt.Errorf("ctutil: failed to hash rebuilt precertificate leaf for embedded SCT[%d]: %v", index, hashErr)
				res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] cannot be checked: the rebuilt leaf could not be hashed", index))
			} else {
				res.LeafHash = hash
			}
		}
	}

	// Bind the conclusion to the signature material actually carried by the
	// entry: the signed bytes are those of this SCT (including its extensions
	// and timestamp) over the rebuilt leaf.
	if res.LeafBuilt {
		if sct.SCTVersion != ct.V1 {
			res.Err = fmt.Errorf("ctutil: embedded SCT[%d] uses unsupported version %v", index, sct.SCTVersion)
			res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] uses unsupported SCT version %v", index, sct.SCTVersion))
		} else if input, serializeErr := ct.SerializeSCTSignatureInput(sct, ct.LogEntry{Leaf: *leaf}); serializeErr != nil {
			res.Err = fmt.Errorf("ctutil: failed to serialize signature input for embedded SCT[%d]: %v", index, serializeErr)
			res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] signature input could not be reproduced (%v)", index, serializeErr))
		} else {
			res.SignedInput = input
		}
	}

	matches := logsByID[sct.LogID.KeyID]
	if len(matches) == 0 {
		res.Verdict = SCTUnknownLog
		res.Err = fmt.Errorf("ctutil: embedded SCT[%d] log ID %x is not present in the supplied log list", index, sct.LogID.KeyID)
		res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] names log ID %x, which is not in the supplied log list; its signature cannot be attributed to a known key", index, sct.LogID.KeyID))
		return res
	}

	selected := matches[0]
	for _, match := range matches {
		if match.verifier != nil {
			selected = match
			break
		}
	}
	res.Log = selected.log
	res.LogMatchBasis = selected.basis
	if len(matches) > 1 {
		res.LogMatchBasis += fmt.Sprintf("; %d catalog entries share this log ID", len(matches))
	}

	// A verdict can only be reached with a usable log key and the reproduced
	// signed input. Anything else is an evidence gap, not a failed signature.
	if selected.verifier == nil || len(res.SignedInput) == 0 {
		res.Verdict = SCTNotVerifiable
		if selected.verifier == nil && selected.keyErr != nil {
			res.Err = selected.keyErr
			res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] matched log %q, but its public key cannot be used: %v", index, selected.log.Description, selected.keyErr))
		}
		if len(res.EvidenceGaps) == 0 {
			if res.Err == nil {
				res.Err = fmt.Errorf("ctutil: embedded SCT[%d] has no usable verification material", index)
			}
			res.EvidenceGaps = append(res.EvidenceGaps, fmt.Sprintf("embedded SCT[%d] has no usable verification material", index))
		}
		return res
	}

	res.SignatureChecked = true
	if verifyErr := selected.verifier.VerifySCTSignature(sct, ct.LogEntry{Leaf: *leaf}); verifyErr != nil {
		res.Verdict = SCTSignatureInvalid
		res.Err = fmt.Errorf("ctutil: embedded SCT[%d] signature from log %q did not verify: %v", index, selected.log.Description, verifyErr)
		return res
	}
	res.Verdict = SCTVerified
	res.SignatureValid = true
	return res
}
