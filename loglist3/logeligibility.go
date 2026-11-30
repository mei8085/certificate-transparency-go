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

package loglist3

import (
	"time"

	"github.com/google/certificate-transparency-go/x509"
)

// EligibilityVerdict is the conclusion reached for a single candidate log
// shard with respect to a particular certificate.
type EligibilityVerdict int

const (
	// UnknownVerdict means that the available evidence is not sufficient to
	// decide whether the shard can accept the certificate. This happens when
	// trust material for the shard is missing or unusable.
	UnknownVerdict EligibilityVerdict = iota
	// Eligible means that every check for which evidence is available
	// succeeded and the shard can accept the certificate.
	Eligible
	// Ineligible means that at least one check failed and the shard cannot
	// accept the certificate; EligibilityExplanation.Reason names the
	// highest-priority failure.
	Ineligible
)

// String returns a stable, human-readable name of the verdict.
func (v EligibilityVerdict) String() string {
	switch v {
	case Eligible:
		return "Eligible"
	case Ineligible:
		return "Ineligible"
	default:
		return "Unknown"
	}
}

// EligibilityReason is the single reason backing an EligibilityVerdict. The
// zero value (EligibleReason) means that no exclusion reason applies.
//
// Reasons are grouped by the check that produces them and Explain applies the
// checks in a stable priority order, reporting only the first definitive
// failure:
//
//  1. log-status exclusions (DisallowedLogStatus): the shard is not currently
//     allowed to receive submissions at all,
//  2. temporal exclusions (TemporalIntervalMismatch): the certificate's
//     lifetime does not fit the shard's accepted interval,
//  3. trust-root exclusions (RootNotAccepted, NonCARoot): the shard is known
//     not to accept the chain's root, or the supplied chain cannot establish
//     root acceptance,
//  4. insufficient-evidence markers (NoRootMaterial, UnknownLogRoots): no
//     definitive exclusion could be established, so the verdict is Unknown.
type EligibilityReason int

const (
	// EligibleReason means that no exclusion reason applies.
	EligibleReason EligibilityReason = iota
	// DisallowedLogStatus means that the shard's current state is not among
	// the allowed states (e.g. a retired or read-only shard).
	DisallowedLogStatus
	// TemporalIntervalMismatch means that the certificate's NotAfter falls
	// outside of the shard's TemporalInterval.
	TemporalIntervalMismatch
	// RootNotAccepted means that the shard is known to accept a set of trust
	// roots and the certificate's root is not in that set.
	RootNotAccepted
	// NonCARoot means that the certificate supplied as the chain root is not
	// a CA certificate, so root acceptance cannot be established.
	NonCARoot
	// NoRootMaterial means that no root certificate was supplied for the
	// chain, so root acceptance cannot be evaluated.
	NoRootMaterial
	// UnknownLogRoots means that the shard is absent from the LogRoots
	// collection, so its accepted roots are unknown.
	UnknownLogRoots
)

// String returns a stable, human-readable name of the reason.
func (r EligibilityReason) String() string {
	switch r {
	case DisallowedLogStatus:
		return "DisallowedLogStatus"
	case TemporalIntervalMismatch:
		return "TemporalIntervalMismatch"
	case RootNotAccepted:
		return "RootNotAccepted"
	case NonCARoot:
		return "NonCARoot"
	case NoRootMaterial:
		return "NoRootMaterial"
	case UnknownLogRoots:
		return "UnknownLogRoots"
	default:
		return "Eligible"
	}
}

// EligibilityExplanation explains why a single candidate log shard is or is
// not suitable for the certificate under consideration.
type EligibilityExplanation struct {
	// OperatorName is the name of the operator running the shard.
	OperatorName string
	// Description is the shard's human-readable description from the log list.
	Description string
	// LogURL is the RFC 6962 HTTPS API URL for a Log, or the Static CT API
	// submission URL for a TiledLog.
	LogURL string
	// LogID is the SHA-256 hash of the shard's public key.
	LogID []byte
	// IsTiledLog distinguishes Static CT API (tiled) shards from RFC 6962
	// shards.
	IsTiledLog bool
	// LogStatus is the shard's state as recorded in the log list.
	LogStatus LogStatus
	// TemporalInterval is the shard's accepted certificate-lifetime interval,
	// or nil when the shard imposes no temporal restriction.
	TemporalInterval *TemporalInterval
	// Verdict is the final conclusion for this shard.
	Verdict EligibilityVerdict
	// Reason is the single, highest-priority reason backing the verdict:
	// EligibleReason for Eligible shards, an exclusion reason for Ineligible
	// shards, and an insufficient-evidence marker for Unknown shards.
	Reason EligibilityReason
}

// LogEligibility is the per-shard eligibility explanation for a certificate.
// Every shard of the explained log list appears exactly once, in the same
// operator and shard order as in the source log list, and the source log list
// and root collection are left unmodified.
type LogEligibility struct {
	// Explanations holds one entry per candidate shard.
	Explanations []EligibilityExplanation
}

// DefaultAllowedLogStatuses returns the log states that are, by default,
// allowed to receive certificate submissions.
func DefaultAllowedLogStatuses() []LogStatus {
	return []LogStatus{PendingLogStatus, QualifiedLogStatus, UsableLogStatus}
}

// Explain determines, for every RFC 6962 Log and Static CT API TiledLog of
// the log list, whether the shard can accept the given certificate.
//
// Each shard receives one of three verdicts:
//   - Eligible: all checks for which evidence exists succeeded;
//   - Ineligible: a definitive exclusion was found, reported via Reason;
//   - Unknown: the evidence is insufficient (e.g. missing trust material).
//
// Exclusion reasons follow a stable priority: shard state first, then the
// certificate-lifetime (temporal interval) check, then the trust-root check.
// When several conditions exclude a shard, only the highest-priority reason is
// reported.
//
// allowedStatuses restricts which log states may receive submissions; pass
// DefaultAllowedLogStatuses for the usual set. A shard whose state is not
// allowed is Ineligible with reason DisallowedLogStatus, regardless of any
// other condition.
//
// certRoot is the root of the certificate's chain (expected to be a CA
// certificate) and roots maps shard URLs to the trust roots they accept.
// Missing trust material never causes an Ineligible verdict: shards absent
// from roots, and chains supplied without a root, get an Unknown verdict
// instead of being described as trusted.
//
// A nil certificate yields an empty result. The receiver log list and the
// roots collection are not modified.
func (ll *LogList) Explain(cert *x509.Certificate, certRoot *x509.Certificate, roots LogRoots, allowedStatuses []LogStatus) LogEligibility {
	var result LogEligibility
	if cert == nil {
		return result
	}
	allowed := make(map[LogStatus]bool, len(allowedStatuses))
	for _, status := range allowedStatuses {
		allowed[status] = true
	}

	for _, op := range ll.Operators {
		for _, l := range op.Logs {
			result.Explanations = append(result.Explanations,
				explainShard(op.Name, l.Description, l.URL, l.LogID, false, l.State, l.TemporalInterval, cert, certRoot, roots, allowed))
		}
		for _, l := range op.TiledLogs {
			result.Explanations = append(result.Explanations,
				explainShard(op.Name, l.Description, l.SubmissionURL, l.LogID, true, l.State, l.TemporalInterval, cert, certRoot, roots, allowed))
		}
	}
	return result
}

// explainShard evaluates one shard against the certificate and returns its
// eligibility explanation. Checks are applied in priority order and the first
// definitive failure determines the reported reason.
func explainShard(operatorName, description, url string, logID []byte, isTiled bool, state *LogStates, interval *TemporalInterval, cert *x509.Certificate, certRoot *x509.Certificate, roots LogRoots, allowedStatuses map[LogStatus]bool) EligibilityExplanation {
	explanation := EligibilityExplanation{
		OperatorName:     operatorName,
		Description:      description,
		LogURL:           url,
		LogID:            logID,
		IsTiledLog:       isTiled,
		LogStatus:        state.LogStatus(),
		TemporalInterval: interval,
	}

	// Priority 1: the shard must be in an allowed state.
	if !allowedStatuses[explanation.LogStatus] {
		explanation.Verdict = Ineligible
		explanation.Reason = DisallowedLogStatus
		return explanation
	}

	// Priority 2: the certificate's lifetime must fit the shard's interval.
	if !temporallyFits(cert.NotAfter, interval) {
		explanation.Verdict = Ineligible
		explanation.Reason = TemporalIntervalMismatch
		return explanation
	}

	// Priority 3: trust-root acceptance. Missing or unusable evidence is
	// reported as Unknown rather than as confirmed trust.
	switch reason := rootAcceptanceReason(certRoot, roots, url); reason {
	case EligibleReason:
		explanation.Verdict = Eligible
		explanation.Reason = EligibleReason
	default:
		explanation.Reason = reason
		if reason == RootNotAccepted || reason == NonCARoot {
			explanation.Verdict = Ineligible
		} else {
			// NoRootMaterial and UnknownLogRoots: no definitive exclusion.
			explanation.Verdict = UnknownVerdict
		}
	}
	return explanation
}

// temporallyFits reports whether notAfter lies within a shard's temporal
// interval. A nil interval imposes no restriction and always fits. This uses
// the same inclusive-start/exclusive-end comparison as TemporallyCompatible.
func temporallyFits(notAfter time.Time, interval *TemporalInterval) bool {
	if interval == nil {
		return true
	}
	return notAfter.Before(interval.EndExclusive) &&
		(notAfter.After(interval.StartInclusive) || notAfter.Equal(interval.StartInclusive))
}

// rootAcceptanceReason evaluates trust-root acceptance for one shard and
// returns EligibleReason when acceptance is confirmed, an Ineligible-grade
// reason (RootNotAccepted, NonCARoot) when rejection is confirmed, or an
// Unknown-grade reason (NoRootMaterial, UnknownLogRoots) when the evidence is
// insufficient. This mirrors the inclusion rules of RootCompatible.
func rootAcceptanceReason(certRoot *x509.Certificate, roots LogRoots, shardURL string) EligibilityReason {
	// A fully rooted chain is expected; a non-CA final certificate means the
	// supplied chain cannot establish root acceptance.
	if certRoot != nil && !certRoot.IsCA {
		return NonCARoot
	}
	pool, ok := roots[shardURL]
	if !ok {
		// No root information is held for this shard: do not assume anything
		// about the roots it accepts.
		return UnknownLogRoots
	}
	if certRoot == nil {
		// The chain was supplied without a root, so it cannot be matched
		// against the shard's accepted roots.
		return NoRootMaterial
	}
	if !pool.Included(certRoot) {
		return RootNotAccepted
	}
	return EligibleReason
}

// EligibleLogList returns a LogList containing exactly the shards whose
// verdict is Eligible or Unknown. This matches the inclusion semantics of the
// existing filtering pipeline (TemporallyCompatible followed by
// RootCompatible applied to allowed-state shards), so the explanation can be
// cross-checked against Compatible/RootCompatible/TemporallyCompatible.
//
// The returned LogList is built from the receiver and shares the original
// Log/TiledLog pointers; neither the receiver nor the eligibility result is
// modified.
func (e LogEligibility) EligibleLogList(ll *LogList) LogList {
	eligible := make(map[string]bool)
	unknown := make(map[string]bool)
	for _, explanation := range e.Explanations {
		switch explanation.Verdict {
		case Eligible:
			eligible[explanation.LogURL] = true
		case UnknownVerdict:
			unknown[explanation.LogURL] = true
		}
	}

	var compatible LogList
	for _, op := range ll.Operators {
		compatibleOp := *op
		compatibleOp.Logs = []*Log{}
		for _, l := range op.Logs {
			if eligible[l.URL] || unknown[l.URL] {
				compatibleOp.Logs = append(compatibleOp.Logs, l)
			}
		}
		compatibleOp.TiledLogs = []*TiledLog{}
		for _, l := range op.TiledLogs {
			if eligible[l.SubmissionURL] || unknown[l.SubmissionURL] {
				compatibleOp.TiledLogs = append(compatibleOp.TiledLogs, l)
			}
		}
		if len(compatibleOp.Logs) > 0 || len(compatibleOp.TiledLogs) > 0 {
			compatible.Operators = append(compatible.Operators, &compatibleOp)
		}
	}
	return compatible
}
