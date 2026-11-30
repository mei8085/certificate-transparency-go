// Copyright 2026 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package loglist3

import (
	"testing"
	"time"

	"github.com/google/certificate-transparency-go/testdata"
	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509util"

	"github.com/kylelemons/godebug/pretty"
)

const (
	aviatorURL    = "https://ct.googleapis.com/aviator/"
	icarusURL     = "https://ct.googleapis.com/icarus/"
	racketeerURL  = "https://ct.googleapis.com/racketeer/"
	rocketeerURL  = "https://ct.googleapis.com/rocketeer/"
	argon2020URL  = "https://ct.googleapis.com/logs/argon2020/"
	bobURL        = "https://log.bob.io"
	tiledUsable   = "https://tiled.example/usable/"
	tiledRetired  = "https://tiled.example/retired/"
	tiledInterval = "https://tiled.example/interval/"
	tiledUnknown  = "https://tiled.example/unknown/"
)

// tiledSampleLogList is a log list containing only Static CT API (tiled)
// shards, covering every eligibility path.
var tiledSampleLogList = LogList{
	IsAllLogs: true,
	Operators: []*Operator{
		{
			Name: "Tiled Operator",
			Logs: make([]*Log, 0),
			TiledLogs: []*TiledLog{
				{
					Description:   "Tiled usable shard",
					LogID:         deb64("aPaY+B9kgr46jO65KB1M/HFRXWeT1ETRCmesu09P+8Q="),
					SubmissionURL: tiledUsable,
					State:         &LogStates{Usable: &LogState{Timestamp: time.Unix(1500000000, 0).UTC()}},
				},
				{
					Description:   "Tiled retired shard",
					LogID:         deb64("KTxRllTIOWW6qlD8WAfUt2+/WHopctykwwz05UVH9Hg="),
					SubmissionURL: tiledRetired,
					State:         &LogStates{Retired: &LogState{Timestamp: time.Unix(1500000000, 0).UTC()}},
				},
				{
					Description:   "Tiled interval-restricted shard",
					LogID:         deb64("7kEv4llINIlh4vPgjGgugT7A/3cLbXUXF2OvMBT/l2g="),
					SubmissionURL: tiledInterval,
					State:         &LogStates{Usable: &LogState{Timestamp: time.Unix(1500000000, 0).UTC()}},
					TemporalInterval: &TemporalInterval{
						StartInclusive: mustParseTime(time.RFC3339, "2020-01-01T00:00:00Z"),
						EndExclusive:   mustParseTime(time.RFC3339, "2021-01-01T00:00:00Z"),
					},
				},
				{
					Description:   "Tiled shard without root material",
					LogID:         deb64("7ku9t3XOYLrhQmkfq+GeZqMPfl+wctiDAMR7iXqo/cs="),
					SubmissionURL: tiledUnknown,
					State:         &LogStates{Qualified: &LogState{Timestamp: time.Unix(1500000000, 0).UTC()}},
				},
			},
		},
	},
}

// tiledRoots contains accepted-root information for three of the four tiled
// shards; tiledUnknown is deliberately absent to exercise the unknown path.
func tiledRoots(rootPEM string) LogRoots {
	roots := LogRoots{
		tiledUsable:   x509util.NewPEMCertPool(),
		tiledRetired:  x509util.NewPEMCertPool(),
		tiledInterval: x509util.NewPEMCertPool(),
	}
	roots[tiledUsable].AppendCertsFromPEM([]byte(rootPEM))
	roots[tiledRetired].AppendCertsFromPEM([]byte(rootPEM))
	roots[tiledInterval].AppendCertsFromPEM([]byte(rootPEM))
	return roots
}

func explanationByURL(result LogEligibility, url string) EligibilityExplanation {
	for _, e := range result.Explanations {
		if e.LogURL == url {
			return e
		}
	}
	return EligibilityExplanation{}
}

func TestExplainVerdictConstants(t *testing.T) {
	// Stable string representations are part of the explanation contract.
	for _, test := range []struct {
		verdict EligibilityVerdict
		want    string
	}{
		{UnknownVerdict, "Unknown"},
		{Eligible, "Eligible"},
		{Ineligible, "Ineligible"},
	} {
		if got := test.verdict.String(); got != test.want {
			t.Errorf("%v.String() = %q, want %q", test.verdict, got, test.want)
		}
	}
	for _, test := range []struct {
		reason EligibilityReason
		want   string
	}{
		{EligibleReason, "Eligible"},
		{DisallowedLogStatus, "DisallowedLogStatus"},
		{TemporalIntervalMismatch, "TemporalIntervalMismatch"},
		{RootNotAccepted, "RootNotAccepted"},
		{NonCARoot, "NonCARoot"},
		{NoRootMaterial, "NoRootMaterial"},
		{UnknownLogRoots, "UnknownLogRoots"},
	} {
		if got := test.reason.String(); got != test.want {
			t.Errorf("%v.String() = %q, want %q", test.reason, got, test.want)
		}
	}
}

func TestExplainRFC6962Shards(t *testing.T) {
	cert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))
	caCert, _ := x509util.CertificateFromPEM([]byte(testdata.CACertPEM))
	// A leaf certificate standing in for a non-CA chain root.
	leafCert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))

	// All shards are temporally compatible at this NotAfter.
	fittingNotAfter := stripErr(time.Parse(time.UnixDate, "Sat Nov 8 11:06:00 PST 2014"))

	tests := []struct {
		name            string
		cert            *x509.Certificate
		certRoot        *x509.Certificate
		roots           LogRoots
		allowedStatus   []LogStatus
		wantVerdict     map[string]EligibilityVerdict
		wantReason      map[string]EligibilityReason
		wantExplanation int
	}{
		{
			name:          "RootedChainFullRoots",
			cert:          cert,
			certRoot:      caCert,
			roots:         artificialRoots(testdata.CACertPEM),
			allowedStatus: DefaultAllowedLogStatuses(),
			wantVerdict: map[string]EligibilityVerdict{
				aviatorURL:   Ineligible,     // read-only: disallowed status.
				icarusURL:    UnknownVerdict, // usable, but no root material held for icarus.
				racketeerURL: Ineligible,     // undefined state is not an allowed status.
				rocketeerURL: Ineligible,     // undefined state is not an allowed status.
				argon2020URL: Ineligible,     // qualified is allowed, but interval mismatch.
				bobURL:       Ineligible,     // retired: disallowed status.
			},
			wantReason: map[string]EligibilityReason{
				aviatorURL:   DisallowedLogStatus,
				icarusURL:    UnknownLogRoots,
				racketeerURL: DisallowedLogStatus,
				rocketeerURL: DisallowedLogStatus,
				argon2020URL: TemporalIntervalMismatch,
				bobURL:       DisallowedLogStatus,
			},
			wantExplanation: 6,
		},
		{
			name:     "RootAccepted",
			cert:     cert,
			certRoot: caCert,
			roots:    artificialRoots(testdata.CACertPEM),
			allowedStatus: []LogStatus{
				UsableLogStatus, PendingLogStatus, QualifiedLogStatus,
				ReadOnlyLogStatus, RetiredLogStatus, RejectedLogStatus,
			},
			wantVerdict: map[string]EligibilityVerdict{
				aviatorURL:   Ineligible, // read-only allowed here; its empty pool rejects the root.
				icarusURL:    UnknownVerdict,
				racketeerURL: Ineligible, // undefined state still not allowed.
				rocketeerURL: Ineligible,
				argon2020URL: Ineligible,
				bobURL:       Eligible, // only bob's pool contains the CA root.
			},
			wantReason: map[string]EligibilityReason{
				aviatorURL:   RootNotAccepted,
				icarusURL:    UnknownLogRoots,
				racketeerURL: DisallowedLogStatus,
				rocketeerURL: DisallowedLogStatus,
				argon2020URL: TemporalIntervalMismatch,
				bobURL:       EligibleReason,
			},
			wantExplanation: 6,
		},
		{
			name:          "RootNotAccepted",
			cert:          cert,
			certRoot:      caCert,
			roots:         artificialRoots(testdata.TestPreCertPEM), // pool holds a different cert.
			allowedStatus: DefaultAllowedLogStatuses(),
			wantVerdict: map[string]EligibilityVerdict{
				aviatorURL:   Ineligible,
				icarusURL:    UnknownVerdict,
				racketeerURL: Ineligible,
				rocketeerURL: Ineligible,
				argon2020URL: Ineligible,
				bobURL:       Ineligible,
			},
			wantReason: map[string]EligibilityReason{
				aviatorURL:   DisallowedLogStatus, // status outranks root rejection.
				icarusURL:    UnknownLogRoots,
				racketeerURL: DisallowedLogStatus,
				rocketeerURL: DisallowedLogStatus,
				argon2020URL: TemporalIntervalMismatch, // interval outranks root rejection.
				bobURL:       DisallowedLogStatus,
			},
			wantExplanation: 6,
		},
		{
			name:          "RootNotAcceptedReportedWhenOtherChecksPass",
			cert:          cert,
			certRoot:      caCert,
			roots:         artificialRoots(testdata.TestPreCertPEM),
			allowedStatus: []LogStatus{UsableLogStatus, ReadOnlyLogStatus, RetiredLogStatus, RejectedLogStatus},
			wantVerdict: map[string]EligibilityVerdict{
				aviatorURL: Ineligible, // read-only allowed now; pool exists and root not included.
				bobURL:     Ineligible, // retired allowed now; same root rejection.
				icarusURL:  UnknownVerdict,
			},
			wantReason: map[string]EligibilityReason{
				aviatorURL: RootNotAccepted,
				bobURL:     RootNotAccepted,
				icarusURL:  UnknownLogRoots,
			},
			wantExplanation: 6,
		},
		{
			name:          "NonCARoot",
			cert:          cert,
			certRoot:      leafCert, // leaf is not a CA.
			roots:         artificialRoots(testdata.CACertPEM),
			allowedStatus: []LogStatus{UsableLogStatus, ReadOnlyLogStatus, RetiredLogStatus, RejectedLogStatus},
			wantVerdict: map[string]EligibilityVerdict{
				aviatorURL:   Ineligible, // allowed state; non-CA root then short-circuits.
				bobURL:       Ineligible,
				icarusURL:    Ineligible, // non-CA root short-circuits even when roots are unknown.
				racketeerURL: Ineligible, // undefined state fails the status check first.
				rocketeerURL: Ineligible,
				argon2020URL: Ineligible, // qualified is not in the allowed set here.
			},
			wantReason: map[string]EligibilityReason{
				aviatorURL:   NonCARoot,
				bobURL:       NonCARoot,
				icarusURL:    NonCARoot,
				racketeerURL: DisallowedLogStatus,
				rocketeerURL: DisallowedLogStatus,
				argon2020URL: DisallowedLogStatus,
			},
			wantExplanation: 6,
		},
		{
			name:          "NoRootMaterial",
			cert:          cert,
			certRoot:      nil,
			roots:         artificialRoots(testdata.CACertPEM),
			allowedStatus: DefaultAllowedLogStatuses(),
			wantVerdict: map[string]EligibilityVerdict{
				aviatorURL:   Ineligible,
				icarusURL:    UnknownVerdict, // no pool: unknown roots.
				racketeerURL: Ineligible,     // undefined state is not allowed.
				rocketeerURL: Ineligible,
				argon2020URL: Ineligible,
				bobURL:       Ineligible, // disallowed status outranks the missing chain root.
			},
			wantReason: map[string]EligibilityReason{
				aviatorURL:   DisallowedLogStatus,
				icarusURL:    UnknownLogRoots,
				racketeerURL: DisallowedLogStatus,
				rocketeerURL: DisallowedLogStatus,
				argon2020URL: TemporalIntervalMismatch,
				bobURL:       DisallowedLogStatus,
			},
			wantExplanation: 6,
		},
		{
			name:            "NilCert",
			cert:            nil,
			certRoot:        caCert,
			roots:           artificialRoots(testdata.CACertPEM),
			allowedStatus:   DefaultAllowedLogStatuses(),
			wantVerdict:     map[string]EligibilityVerdict{},
			wantReason:      map[string]EligibilityReason{},
			wantExplanation: 0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.cert != nil {
				test.cert.NotAfter = fittingNotAfter
			}
			got := sampleLogList.Explain(test.cert, test.certRoot, test.roots, test.allowedStatus)
			if len(got.Explanations) != test.wantExplanation {
				t.Fatalf("got %d explanations, want %d", len(got.Explanations), test.wantExplanation)
			}
			for url, wantVerdict := range test.wantVerdict {
				e := explanationByURL(got, url)
				if e.LogURL == "" {
					t.Errorf("no explanation for %s", url)
					continue
				}
				if e.Verdict != wantVerdict {
					t.Errorf("%s: verdict = %s, want %s", url, e.Verdict, wantVerdict)
				}
				if wantReason, ok := test.wantReason[url]; ok && e.Reason != wantReason {
					t.Errorf("%s: reason = %s, want %s", url, e.Reason, wantReason)
				}
			}
		})
	}
}

func TestExplainTiledShards(t *testing.T) {
	cert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))
	caCert, _ := x509util.CertificateFromPEM([]byte(testdata.CACertPEM))

	tests := []struct {
		name        string
		notAfter    time.Time
		certRoot    *x509.Certificate
		roots       LogRoots
		wantVerdict map[string]EligibilityVerdict
		wantReason  map[string]EligibilityReason
	}{
		{
			name:     "AllEvidenceAvailable",
			notAfter: stripErr(time.Parse(time.RFC3339, "2020-06-01T00:00:00Z")),
			certRoot: caCert,
			roots:    tiledRoots(testdata.CACertPEM),
			wantVerdict: map[string]EligibilityVerdict{
				tiledUsable:   Eligible,
				tiledRetired:  Ineligible,
				tiledInterval: Eligible,
				tiledUnknown:  UnknownVerdict, // absent from roots.
			},
			wantReason: map[string]EligibilityReason{
				tiledUsable:   EligibleReason,
				tiledRetired:  DisallowedLogStatus,
				tiledInterval: EligibleReason,
				tiledUnknown:  UnknownLogRoots,
			},
		},
		{
			name:     "TiledTemporalMismatch",
			notAfter: stripErr(time.Parse(time.RFC3339, "2022-06-01T00:00:00Z")),
			certRoot: caCert,
			roots:    tiledRoots(testdata.CACertPEM),
			wantVerdict: map[string]EligibilityVerdict{
				tiledUsable:   Eligible,
				tiledRetired:  Ineligible,
				tiledInterval: Ineligible,
				tiledUnknown:  UnknownVerdict,
			},
			wantReason: map[string]EligibilityReason{
				tiledUsable:   EligibleReason,
				tiledRetired:  DisallowedLogStatus,
				tiledInterval: TemporalIntervalMismatch,
				tiledUnknown:  UnknownLogRoots,
			},
		},
		{
			name:     "TiledRootRejection",
			notAfter: stripErr(time.Parse(time.RFC3339, "2020-06-01T00:00:00Z")),
			certRoot: caCert,
			roots:    tiledRoots(testdata.TestPreCertPEM), // wrong root in pools.
			wantVerdict: map[string]EligibilityVerdict{
				tiledUsable:   Ineligible,
				tiledRetired:  Ineligible,
				tiledInterval: Ineligible,
				tiledUnknown:  UnknownVerdict,
			},
			wantReason: map[string]EligibilityReason{
				tiledUsable:   RootNotAccepted,
				tiledRetired:  DisallowedLogStatus, // status outranks root rejection.
				tiledInterval: RootNotAccepted,
				tiledUnknown:  UnknownLogRoots,
			},
		},
		{
			name:     "TiledNoRootMaterial",
			notAfter: stripErr(time.Parse(time.RFC3339, "2020-06-01T00:00:00Z")),
			certRoot: nil,
			roots:    tiledRoots(testdata.CACertPEM),
			wantVerdict: map[string]EligibilityVerdict{
				tiledUsable:   UnknownVerdict, // pool known, but no chain root given.
				tiledRetired:  Ineligible,
				tiledInterval: UnknownVerdict,
				tiledUnknown:  UnknownVerdict,
			},
			wantReason: map[string]EligibilityReason{
				tiledUsable:   NoRootMaterial,
				tiledRetired:  DisallowedLogStatus,
				tiledInterval: NoRootMaterial,
				tiledUnknown:  UnknownLogRoots,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cert.NotAfter = test.notAfter
			got := tiledSampleLogList.Explain(cert, test.certRoot, test.roots, DefaultAllowedLogStatuses())
			if len(got.Explanations) != len(tiledSampleLogList.Operators[0].TiledLogs) {
				t.Fatalf("got %d explanations, want %d", len(got.Explanations), len(tiledSampleLogList.Operators[0].TiledLogs))
			}
			for url, wantVerdict := range test.wantVerdict {
				e := explanationByURL(got, url)
				if e.LogURL == "" {
					t.Errorf("no explanation for %s", url)
					continue
				}
				if !e.IsTiledLog {
					t.Errorf("%s: IsTiledLog = false, want true", url)
				}
				if e.Verdict != wantVerdict {
					t.Errorf("%s: verdict = %s, want %s", url, e.Verdict, wantVerdict)
				}
				if e.Reason != test.wantReason[url] {
					t.Errorf("%s: reason = %s, want %s", url, e.Reason, test.wantReason[url])
				}
			}
		})
	}
}

func TestExplainOrderAndMetadata(t *testing.T) {
	cert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))
	cert.NotAfter = stripErr(time.Parse(time.UnixDate, "Sat Nov 8 11:06:00 PST 2014"))

	got := sampleLogList.Explain(cert, nil, artificialRoots(testdata.CACertPEM), DefaultAllowedLogStatuses())

	// Explanations follow the operator/shard order of the source log list.
	var gotURLs []string
	for _, e := range got.Explanations {
		gotURLs = append(gotURLs, e.LogURL)
	}
	var wantURLs []string
	for _, op := range sampleLogList.Operators {
		for _, l := range op.Logs {
			wantURLs = append(wantURLs, l.URL)
		}
		for _, l := range op.TiledLogs {
			wantURLs = append(wantURLs, l.SubmissionURL)
		}
	}
	if len(gotURLs) != len(wantURLs) {
		t.Fatalf("got %d URLs %v, want %d %v", len(gotURLs), gotURLs, len(wantURLs), wantURLs)
	}
	for i := range wantURLs {
		if gotURLs[i] != wantURLs[i] {
			t.Errorf("position %d: got %s, want %s", i, gotURLs[i], wantURLs[i])
		}
	}

	e := explanationByURL(got, icarusURL)
	if e.OperatorName != "Google" || e.Description != "Google 'Icarus' log" {
		t.Errorf("metadata not propagated: %+v", e)
	}
	if e.LogStatus != UsableLogStatus {
		t.Errorf("LogStatus = %s, want UsableLogStatus", e.LogStatus)
	}
	if e.IsTiledLog {
		t.Errorf("RFC 6962 shard reported as tiled")
	}
}

func TestEligibleLogListCrossChecksCompatible(t *testing.T) {
	cert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))
	caCert, _ := x509util.CertificateFromPEM([]byte(testdata.CACertPEM))
	cert.NotAfter = stripErr(time.Parse(time.UnixDate, "Sat Nov 8 11:06:00 PST 2014"))

	roots := artificialRoots(testdata.CACertPEM)

	// Restrict the list to allowed-state shards first, as the distributor
	// does, then compare the explanation-derived list against Compatible.
	allowed := sampleLogList.SelectByStatus(DefaultAllowedLogStatuses())
	got := allowed.Explain(cert, caCert, roots, DefaultAllowedLogStatuses())
	reconstructed := got.EligibleLogList(&allowed)
	want := allowed.Compatible(cert, caCert, roots)

	if diff := pretty.Compare(reconstructed, want); diff != "" {
		t.Errorf("EligibleLogList() vs Compatible() diff (-got +want):\n%s", diff)
	}
}

func TestEligibleLogListCrossChecksTiled(t *testing.T) {
	cert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))
	caCert, _ := x509util.CertificateFromPEM([]byte(testdata.CACertPEM))
	cert.NotAfter = stripErr(time.Parse(time.RFC3339, "2020-06-01T00:00:00Z"))

	roots := tiledRoots(testdata.CACertPEM)
	allowed := tiledSampleLogList.SelectByStatus(DefaultAllowedLogStatuses())
	got := allowed.Explain(cert, caCert, roots, DefaultAllowedLogStatuses())
	reconstructed := got.EligibleLogList(&allowed)
	want := allowed.Compatible(cert, caCert, roots)

	if diff := pretty.Compare(reconstructed, want); diff != "" {
		t.Errorf("tiled EligibleLogList() vs Compatible() diff (-got +want):\n%s", diff)
	}
}

func TestEligibleLogListCrossChecksNoRootMaterial(t *testing.T) {
	cert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))
	cert.NotAfter = stripErr(time.Parse(time.UnixDate, "Sat Nov 8 11:06:00 PST 2014"))

	roots := artificialRoots(testdata.CACertPEM)
	allowed := sampleLogList.SelectByStatus(DefaultAllowedLogStatuses())

	// Chain without a root: RootCompatible includes shards with no pool and
	// drops shards whose pool is known; the explanation must reproduce this
	// via Eligible/Unknown verdicts rather than asserting trust.
	got := allowed.Explain(cert, nil, roots, DefaultAllowedLogStatuses())
	reconstructed := got.EligibleLogList(&allowed)
	want := allowed.Compatible(cert, nil, roots)

	if diff := pretty.Compare(reconstructed, want); diff != "" {
		t.Errorf("no-root EligibleLogList() vs Compatible() diff (-got +want):\n%s", diff)
	}
}

// TestExplainDoesNotMutateInputs ensures the source log list and roots
// collection passed to Explain retain their input contents.
func TestExplainDoesNotMutateInputs(t *testing.T) {
	cert, _ := x509util.CertificateFromPEM([]byte(testdata.TestPreCertPEM))
	caCert, _ := x509util.CertificateFromPEM([]byte(testdata.CACertPEM))
	cert.NotAfter = stripErr(time.Parse(time.UnixDate, "Sat Nov 8 11:06:00 PST 2014"))

	roots := artificialRoots(testdata.CACertPEM)
	wantRootCount := len(roots)
	wantOperators := len(sampleLogList.Operators)

	_ = sampleLogList.Explain(cert, caCert, roots, DefaultAllowedLogStatuses())

	if len(roots) != wantRootCount {
		t.Errorf("roots map changed: got %d entries, want %d", len(roots), wantRootCount)
	}
	if len(sampleLogList.Operators) != wantOperators {
		t.Errorf("log list operators changed: got %d, want %d", len(sampleLogList.Operators), wantOperators)
	}
	// The shards of the original list must still be present.
	for _, op := range sampleLogList.Operators {
		for _, l := range op.Logs {
			if sampleLogList.FindLogByURL(l.URL) == nil {
				t.Errorf("shard %s disappeared from the source log list", l.URL)
			}
		}
	}
}
