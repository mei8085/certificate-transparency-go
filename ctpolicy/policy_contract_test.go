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

package ctpolicy

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/certificate-transparency-go/loglist3"
	"github.com/google/certificate-transparency-go/x509"
)

// This file pins down the policy contracts declared by AppleCTPolicy and
// ChromeCTPolicy:
//   - lifetimeInMonths is a calendar-month calculation (incomplete months are
//     floored), so certificates of an equal length placed at different
//     calendar positions must be bucketed by the same rule;
//   - the embedded-SCT quota derived from that bucket must match what
//     LogsByGroup expresses through its returned Log-groups;
//   - Chrome additionally constrains the operator mix (at least one
//     Google-operated and at least one non-Google-operated log);
//   - when the approved log list cannot satisfy a requirement, LogsByGroup
//     must fail clearly (nil groups + error) instead of silently weakening the
//     policy.
//
// Expected values below are taken from the policy contracts (the lifetime
// buckets and group requirements documented on the two policy types), not
// from the current implementation's output.

const (
	googleCTEmail = "google-ct-logs@googlegroups.com"
)

// policyCert builds a certificate with the given validity window. Only the
// NotBefore/NotAfter fields matter to the policy layer, so no PEM round-trip
// is needed.
func policyCert(notBefore, notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{NotBefore: notBefore, NotAfter: notAfter}
}

// customLogList builds an in-memory log list whose first operator runs
// googLogs logs and whose second operator runs nonGoogLogs logs. Operator
// ownership follows the same contract as loglist3.Operator.GoogleOperated.
func customLogList(googLogs, nonGoogLogs int) *loglist3.LogList {
	ll := &loglist3.LogList{}
	addLogs := func(opName, email string, count int, urlPrefix string) {
		if count == 0 {
			return
		}
		op := &loglist3.Operator{Name: opName, Email: []string{email}}
		for i := range count {
			op.Logs = append(op.Logs, &loglist3.Log{
				Description: opName + " test log",
				URL:         "https://" + urlPrefix + ".example/" + string(rune('a'+i)) + "/",
				MMD:         86400,
			})
		}
		ll.Operators = append(ll.Operators, op)
	}
	addLogs("Google", googleCTEmail, googLogs, "google")
	addLogs("Independent Operator", "independent@example.com", nonGoogLogs, "independent")
	return ll
}

func urlSet(g *LogGroupInfo) map[string]bool {
	s := make(map[string]bool, len(g.LogURLs))
	for u := range g.LogURLs {
		s[u] = true
	}
	return s
}

// requireSatisfiabilityError asserts that an unsatisfiable policy returns no
// partial groups and an error naming the under-resourced group and its actual
// log count, as required by setMinInclusions' contract.
func requireSatisfiabilityError(t *testing.T, policy CTPolicy, cert *x509.Certificate, ll *loglist3.LogList, wantGroup string, wantLogCount int) {
	t.Helper()
	groups, err := policy.LogsByGroup(cert, ll)
	if err == nil {
		t.Fatalf("%s.LogsByGroup: expected error about group %q, got nil error and groups %v", policy.Name(), wantGroup, groups)
	}
	if groups != nil {
		t.Errorf("%s.LogsByGroup: expected nil groups on failure, got %v", policy.Name(), groups)
	}
	if !strings.Contains(err.Error(), wantGroup) {
		t.Errorf("%s.LogsByGroup: error %q does not name the failing group %q", policy.Name(), err.Error(), wantGroup)
	}
	// The diagnostic must state how many logs the failing group actually has.
	if !strings.Contains(err.Error(), strconv.Itoa(wantLogCount)) {
		t.Errorf("%s.LogsByGroup: error %q does not state the actual group size %d", policy.Name(), err.Error(), wantLogCount)
	}
}

// TestLifetimeBucketBoundaries checks every bucket boundary of the shared
// Apple/Chrome lifetime table. The expected months/SCT pairs come straight
// from the documented contract:
//
//	< 15 months -> 2 SCTs, 15..27 -> 3, 28..39 -> 4, >= 40 -> 5.
func TestLifetimeBucketBoundaries(t *testing.T) {
	base := time.Date(2020, time.January, 15, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		months    int // whole months after base; NotAfter is the same day-of-month, so no partial month
		wantMonth int
		wantSCT   int
	}{
		{name: "ZeroMonths", months: 0, wantMonth: 0, wantSCT: 2},
		{name: "FourteenMonthsTopOfFirstBucket", months: 14, wantMonth: 14, wantSCT: 2},
		{name: "FifteenMonthsFirstBoundary", months: 15, wantMonth: 15, wantSCT: 3},
		{name: "TwentySevenMonthsTopOfSecondBucket", months: 27, wantMonth: 27, wantSCT: 3},
		{name: "TwentyEightMonthsSecondBoundary", months: 28, wantMonth: 28, wantSCT: 4},
		{name: "ThirtyNineMonthsTopOfThirdBucket", months: 39, wantMonth: 39, wantSCT: 4},
		{name: "FortyMonthsThirdBoundary", months: 40, wantMonth: 40, wantSCT: 5},
		{name: "SixtyMonthsLongLived", months: 60, wantMonth: 60, wantSCT: 5},
	}

	apple := AppleCTPolicy{}
	chrome := ChromeCTPolicy{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := policyCert(base, base.AddDate(0, tc.months, 0))
			if got := lifetimeInMonths(cert); got != tc.wantMonth {
				t.Errorf("lifetimeInMonths() = %d, want %d", got, tc.wantMonth)
			}
			appleGroups, err := apple.LogsByGroup(cert, sampleLogList(t))
			if err != nil {
				t.Fatalf("Apple LogsByGroup: unexpected error: %v", err)
			}
			if got := appleGroups[BaseName].MinInclusions; got != tc.wantSCT {
				t.Errorf("Apple base MinInclusions = %d, want contract quota %d", got, tc.wantSCT)
			}
			chromeGroups, err := chrome.LogsByGroup(cert, sampleLogList(t))
			if err != nil {
				t.Fatalf("Chrome LogsByGroup: unexpected error: %v", err)
			}
			if got := chromeGroups[BaseName].MinInclusions; got != tc.wantSCT {
				t.Errorf("Chrome base MinInclusions = %d, want contract quota %d", got, tc.wantSCT)
			}
		})
	}
}

// TestEqualLengthDifferentCalendarPosition verifies that the calendar-month
// rule depends on calendar position rather than a nominal day span: pairs of
// certificates with the same whole-month length placed in different months
// (including leap years and month ends) get the same quota, while nominal
// spans differing by one day can cross a bucket boundary because the
// incomplete month is floored.
func TestEqualLengthDifferentCalendarPosition(t *testing.T) {
	tests := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		wantMonth int
		wantSCT   int
	}{
		{
			name:      "FifteenMonthsAcrossLeapYear",
			notBefore: time.Date(2023, time.November, 15, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2025, time.February, 15, 0, 0, 0, 0, time.UTC),
			wantMonth: 15,
			wantSCT:   3,
		},
		{
			name:      "FifteenMonthsNoLeapYear",
			notBefore: time.Date(2021, time.January, 15, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2022, time.April, 15, 0, 0, 0, 0, time.UTC),
			wantMonth: 15,
			wantSCT:   3,
		},
		{
			name:      "FourteenMonthsOneDayShortOfBoundary",
			notBefore: time.Date(2020, time.January, 16, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2021, time.April, 15, 0, 0, 0, 0, time.UTC),
			wantMonth: 14,
			wantSCT:   2,
		},
		{
			name:      "MonthEndToMonthEndTwoMonthsJanuaryToMarch",
			notBefore: time.Date(2023, time.January, 31, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2023, time.March, 31, 0, 0, 0, 0, time.UTC),
			wantMonth: 2,
			wantSCT:   2,
		},
		{
			name:      "MonthEndToMonthEndTwoMonthsFebruaryToApril",
			notBefore: time.Date(2023, time.February, 28, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2023, time.April, 30, 0, 0, 0, 0, time.UTC),
			wantMonth: 2,
			wantSCT:   2,
		},
		{
			name:      "MonthEndPartialMonthFloorsToOne",
			notBefore: time.Date(2023, time.January, 31, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2023, time.March, 30, 0, 0, 0, 0, time.UTC),
			wantMonth: 1,
			wantSCT:   2,
		},
		{
			name:      "FortyMonthsAcrossLeapDay",
			notBefore: time.Date(2020, time.February, 29, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2023, time.June, 29, 0, 0, 0, 0, time.UTC),
			wantMonth: 40,
			wantSCT:   5,
		},
		{
			name:      "FortyMonthsWithoutLeapDay",
			notBefore: time.Date(2021, time.March, 31, 0, 0, 0, 0, time.UTC),
			notAfter:  time.Date(2024, time.July, 31, 0, 0, 0, 0, time.UTC),
			wantMonth: 40,
			wantSCT:   5,
		},
	}

	apple := AppleCTPolicy{}
	chrome := ChromeCTPolicy{}
	ll := sampleLogList(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := policyCert(tc.notBefore, tc.notAfter)
			if got := lifetimeInMonths(cert); got != tc.wantMonth {
				t.Errorf("lifetimeInMonths() = %d, want %d", got, tc.wantMonth)
			}
			appleGroups, err := apple.LogsByGroup(cert, ll)
			if err != nil {
				t.Fatalf("Apple LogsByGroup: unexpected error: %v", err)
			}
			if got := appleGroups[BaseName].MinInclusions; got != tc.wantSCT {
				t.Errorf("Apple base MinInclusions = %d, want %d", got, tc.wantSCT)
			}
			chromeGroups, err := chrome.LogsByGroup(cert, ll)
			if err != nil {
				t.Fatalf("Chrome LogsByGroup: unexpected error: %v", err)
			}
			if got := chromeGroups[BaseName].MinInclusions; got != tc.wantSCT {
				t.Errorf("Chrome base MinInclusions = %d, want %d", got, tc.wantSCT)
			}
		})
	}
}

// TestChromePolicyGroupStructure verifies that the returned groups actually
// express Chrome's operator-mix constraint against the sample log list:
// Google-operated logs and non-Google-operated logs are partitioned into
// their own groups (each requiring one inclusion), while the base group
// covers every approved log and carries the lifetime quota.
func TestChromePolicyGroupStructure(t *testing.T) {
	ll := sampleLogList(t)
	wantGoogle := map[string]bool{}
	wantNonGoogle := map[string]bool{}
	for _, op := range ll.Operators {
		for _, l := range op.Logs {
			if op.GoogleOperated() {
				wantGoogle[l.URL] = true
			} else {
				wantNonGoogle[l.URL] = true
			}
		}
	}
	if len(wantGoogle) == 0 || len(wantNonGoogle) == 0 {
		t.Fatalf("sample log list must contain both operator classes for this test: %d Google, %d non-Google", len(wantGoogle), len(wantNonGoogle))
	}

	// 2-year cert -> 3 SCTs per the lifetime table.
	cert := policyCert(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2022, time.January, 1, 0, 0, 0, 0, time.UTC))
	groups, err := ChromeCTPolicy{}.LogsByGroup(cert, ll)
	if err != nil {
		t.Fatalf("Chrome LogsByGroup: unexpected error: %v", err)
	}
	if len(groups) != 3 {
		t.Fatalf("Chrome policy must return 3 groups (base + 2 operator groups), got %d: %v", len(groups), groups)
	}

	goog, ok := groups["Google-operated"]
	if !ok {
		t.Fatalf("missing Google-operated group; have %v", groups)
	}
	if goog.IsBase || goog.MinInclusions != 1 {
		t.Errorf("Google-operated group: IsBase=%v MinInclusions=%d, want false/1", goog.IsBase, goog.MinInclusions)
	}
	if got := urlSet(goog); !reflect.DeepEqual(got, wantGoogle) {
		t.Errorf("Google-operated membership = %v, want %v", got, wantGoogle)
	}

	nonGoog, ok := groups["Non-Google-operated"]
	if !ok {
		t.Fatalf("missing Non-Google-operated group; have %v", groups)
	}
	if nonGoog.IsBase || nonGoog.MinInclusions != 1 {
		t.Errorf("Non-Google-operated group: IsBase=%v MinInclusions=%d, want false/1", nonGoog.IsBase, nonGoog.MinInclusions)
	}
	if got := urlSet(nonGoog); !reflect.DeepEqual(got, wantNonGoogle) {
		t.Errorf("Non-Google-operated membership = %v, want %v", got, wantNonGoogle)
	}

	base, ok := groups[BaseName]
	if !ok {
		t.Fatalf("missing base group %q; have %v", BaseName, groups)
	}
	if !base.IsBase {
		t.Errorf("base group IsBase = false, want true")
	}
	if base.MinInclusions != 3 {
		t.Errorf("base MinInclusions = %d, want 3 for a 2-year cert", base.MinInclusions)
	}
	wantAll := map[string]bool{}
	for u := range wantGoogle {
		wantAll[u] = true
	}
	for u := range wantNonGoogle {
		wantAll[u] = true
	}
	if got := urlSet(base); !reflect.DeepEqual(got, wantAll) {
		t.Errorf("base group membership = %v, want all approved logs %v", got, wantAll)
	}
}

// TestApplePolicyGroupStructure verifies Apple expresses its policy through a
// single base group covering every approved log with the lifetime quota, and
// introduces no operator-based subgroups.
func TestApplePolicyGroupStructure(t *testing.T) {
	ll := sampleLogList(t)
	wantAll := map[string]bool{}
	for _, op := range ll.Operators {
		for _, l := range op.Logs {
			wantAll[l.URL] = true
		}
	}

	// 3-year cert -> 4 SCTs per the lifetime table.
	cert := policyCert(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2023, time.January, 1, 0, 0, 0, 0, time.UTC))
	groups, err := AppleCTPolicy{}.LogsByGroup(cert, ll)
	if err != nil {
		t.Fatalf("Apple LogsByGroup: unexpected error: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("Apple policy must return exactly the base group, got %d groups: %v", len(groups), groups)
	}
	base, ok := groups[BaseName]
	if !ok {
		t.Fatalf("missing base group %q; have %v", BaseName, groups)
	}
	if !base.IsBase {
		t.Errorf("base group IsBase = false, want true")
	}
	if base.MinInclusions != 4 {
		t.Errorf("base MinInclusions = %d, want 4 for a 3-year cert", base.MinInclusions)
	}
	if got := urlSet(base); !reflect.DeepEqual(got, wantAll) {
		t.Errorf("base group membership = %v, want all approved logs %v", got, wantAll)
	}
}

// TestPolicyName pins the externally visible policy labels.
func TestPolicyName(t *testing.T) {
	if got := (AppleCTPolicy{}).Name(); got != "Apple" {
		t.Errorf("AppleCTPolicy.Name() = %q, want %q", got, "Apple")
	}
	if got := (ChromeCTPolicy{}).Name(); got != "Chrome" {
		t.Errorf("ChromeCTPolicy.Name() = %q, want %q", got, "Chrome")
	}
}

// TestAppleChromeQuotaConsistency guards the shared lifetime table: for every
// tested validity window both policies must derive the same base quota, and
// Chrome's operator groups must keep their fixed one-inclusion requirement.
func TestAppleChromeQuotaConsistency(t *testing.T) {
	base := time.Date(2019, time.June, 10, 0, 0, 0, 0, time.UTC)
	ll := sampleLogList(t)
	apple := AppleCTPolicy{}
	chrome := ChromeCTPolicy{}
	for months := 0; months <= 42; months++ {
		cert := policyCert(base, base.AddDate(0, months, 0))
		appleGroups, err := apple.LogsByGroup(cert, ll)
		if err != nil {
			t.Fatalf("Apple LogsByGroup at %d months: unexpected error: %v", months, err)
		}
		chromeGroups, err := chrome.LogsByGroup(cert, ll)
		if err != nil {
			t.Fatalf("Chrome LogsByGroup at %d months: unexpected error: %v", months, err)
		}
		if appleGroups[BaseName].MinInclusions != chromeGroups[BaseName].MinInclusions {
			t.Errorf("month %d: Apple quota %d != Chrome quota %d", months,
				appleGroups[BaseName].MinInclusions, chromeGroups[BaseName].MinInclusions)
		}
		if chromeGroups["Google-operated"].MinInclusions != 1 || chromeGroups["Non-Google-operated"].MinInclusions != 1 {
			t.Errorf("month %d: Chrome operator groups must each require 1 inclusion, got goog=%d nongoog=%d",
				months, chromeGroups["Google-operated"].MinInclusions, chromeGroups["Non-Google-operated"].MinInclusions)
		}
	}
}

// TestPolicyUnsatisfiable verifies the failure path: whenever the approved log
// list is too small for the base quota, or Chrome cannot fill one of its
// operator groups, the policy must return nil groups and a descriptive error
// rather than a weakened but satisfiable-looking result.
func TestPolicyUnsatisfiable(t *testing.T) {
	shortCert := policyCert(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2021, time.April, 1, 0, 0, 0, 0, time.UTC)) // 15 months -> 3 SCTs
	longCert := policyCert(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)) // 60 months -> 5 SCTs

	tests := []struct {
		name          string
		policy        CTPolicy
		cert          *x509.Certificate
		googLogs      int
		nonGoogLogs   int
		wantErrGroup  string
		wantGroupSize int
	}{
		// Apple: only the all-logs base group exists, so every failure names it.
		{name: "AppleEmptyLogList", policy: AppleCTPolicy{}, cert: shortCert, googLogs: 0, nonGoogLogs: 0, wantErrGroup: BaseName, wantGroupSize: 0},
		{name: "AppleOneLogForQuotaThree", policy: AppleCTPolicy{}, cert: shortCert, googLogs: 1, nonGoogLogs: 0, wantErrGroup: BaseName, wantGroupSize: 1},
		{name: "AppleTwoLogsForQuotaThree", policy: AppleCTPolicy{}, cert: shortCert, googLogs: 2, nonGoogLogs: 0, wantErrGroup: BaseName, wantGroupSize: 2},
		{name: "AppleThreeLogsForQuotaFive", policy: AppleCTPolicy{}, cert: longCert, googLogs: 3, nonGoogLogs: 0, wantErrGroup: BaseName, wantGroupSize: 3},
		{name: "AppleFourLogsForQuotaFive", policy: AppleCTPolicy{}, cert: longCert, googLogs: 2, nonGoogLogs: 2, wantErrGroup: BaseName, wantGroupSize: 4},

		// Chrome: operator groups are built before the base group, so a missing
		// operator class is reported first; otherwise the base group fails.
		{name: "ChromeEmptyLogList", policy: ChromeCTPolicy{}, cert: shortCert, googLogs: 0, nonGoogLogs: 0, wantErrGroup: "Google-operated", wantGroupSize: 0},
		{name: "ChromeMissingGoogleOperator", policy: ChromeCTPolicy{}, cert: shortCert, googLogs: 0, nonGoogLogs: 3, wantErrGroup: "Google-operated", wantGroupSize: 0},
		{name: "ChromeMissingNonGoogleOperator", policy: ChromeCTPolicy{}, cert: shortCert, googLogs: 3, nonGoogLogs: 0, wantErrGroup: "Non-Google-operated", wantGroupSize: 0},
		{name: "ChromeOnlyTwoLogsForQuotaThree", policy: ChromeCTPolicy{}, cert: shortCert, googLogs: 1, nonGoogLogs: 1, wantErrGroup: BaseName, wantGroupSize: 2},
		{name: "ChromeFourLogsForQuotaFive", policy: ChromeCTPolicy{}, cert: longCert, googLogs: 2, nonGoogLogs: 2, wantErrGroup: BaseName, wantGroupSize: 4},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			requireSatisfiabilityError(t, tc.policy, tc.cert, customLogList(tc.googLogs, tc.nonGoogLogs), tc.wantErrGroup, tc.wantGroupSize)
		})
	}
}

// TestPolicyExactlySatisfiable checks the boundary on the success side: when
// the log list has exactly as many logs as the policy needs, LogsByGroup
// succeeds and every group's membership/min-inclusion pair is internally
// consistent (each group can actually meet its requirement).
func TestPolicyExactlySatisfiable(t *testing.T) {
	shortCert := policyCert(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2021, time.April, 1, 0, 0, 0, 0, time.UTC)) // 15 months -> 3 SCTs
	longCert := policyCert(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)) // 60 months -> 5 SCTs

	t.Run("AppleExactlyThreeLogs", func(t *testing.T) {
		ll := customLogList(2, 1)
		groups, err := AppleCTPolicy{}.LogsByGroup(shortCert, ll)
		if err != nil {
			t.Fatalf("Apple LogsByGroup: unexpected error: %v", err)
		}
		base := groups[BaseName]
		if base.MinInclusions != 3 || len(base.LogURLs) != 3 {
			t.Errorf("base: MinInclusions=%d logs=%d, want 3/3", base.MinInclusions, len(base.LogURLs))
		}
	})
	t.Run("AppleExactlyFiveLogs", func(t *testing.T) {
		ll := customLogList(3, 2)
		groups, err := AppleCTPolicy{}.LogsByGroup(longCert, ll)
		if err != nil {
			t.Fatalf("Apple LogsByGroup: unexpected error: %v", err)
		}
		base := groups[BaseName]
		if base.MinInclusions != 5 || len(base.LogURLs) != 5 {
			t.Errorf("base: MinInclusions=%d logs=%d, want 5/5", base.MinInclusions, len(base.LogURLs))
		}
	})
	t.Run("ChromeExactlyThreeLogs", func(t *testing.T) {
		ll := customLogList(2, 1)
		groups, err := ChromeCTPolicy{}.LogsByGroup(shortCert, ll)
		if err != nil {
			t.Fatalf("Chrome LogsByGroup: unexpected error: %v", err)
		}
		if len(groups) != 3 {
			t.Fatalf("want 3 groups, got %d", len(groups))
		}
		for name, g := range groups {
			if len(g.LogURLs) < g.MinInclusions {
				t.Errorf("group %q has %d logs but requires %d inclusions", name, len(g.LogURLs), g.MinInclusions)
			}
		}
		if groups[BaseName].MinInclusions != 3 {
			t.Errorf("base MinInclusions = %d, want 3", groups[BaseName].MinInclusions)
		}
	})
	t.Run("ChromeExactlyFiveLogs", func(t *testing.T) {
		ll := customLogList(3, 2)
		groups, err := ChromeCTPolicy{}.LogsByGroup(longCert, ll)
		if err != nil {
			t.Fatalf("Chrome LogsByGroup: unexpected error: %v", err)
		}
		if len(groups) != 3 {
			t.Fatalf("want 3 groups, got %d", len(groups))
		}
		for name, g := range groups {
			if len(g.LogURLs) < g.MinInclusions {
				t.Errorf("group %q has %d logs but requires %d inclusions", name, len(g.LogURLs), g.MinInclusions)
			}
		}
		if groups[BaseName].MinInclusions != 5 {
			t.Errorf("base MinInclusions = %d, want 5", groups[BaseName].MinInclusions)
		}
	})
}

// TestPolicyGroupWeightAndMappingConsistency checks the auxiliary machinery
// the policy layer relies on: freshly populated groups default every weight
// to 1.0, submission sessions enumerate every member, GroupByLogs reverses the
// membership map correctly, and TotalLogs counts distinct logs across the
// overlapping Chrome groups.
func TestPolicyGroupWeightAndMappingConsistency(t *testing.T) {
	ll := sampleLogList(t)
	cert := getTestCertPEMShort()

	t.Run("ChromeWeightsSessionsAndMapping", func(t *testing.T) {
		groups, err := ChromeCTPolicy{}.LogsByGroup(cert, ll)
		if err != nil {
			t.Fatalf("Chrome LogsByGroup: unexpected error: %v", err)
		}
		for name, g := range groups {
			if len(g.LogWeights) != len(g.LogURLs) {
				t.Errorf("group %q: %d weights for %d logs", name, len(g.LogWeights), len(g.LogURLs))
			}
			for u := range g.LogURLs {
				if g.LogWeights[u] != 1.0 {
					t.Errorf("group %q log %q default weight = %v, want 1.0", name, u, g.LogWeights[u])
				}
			}
			session := g.GetSubmissionSession()
			if len(session) != len(g.LogURLs) {
				t.Errorf("group %q session length = %d, want %d", name, len(session), len(g.LogURLs))
			}
			seen := map[string]bool{}
			for _, u := range session {
				if !g.LogURLs[u] {
					t.Errorf("group %q session includes non-member %q", name, u)
				}
				if seen[u] {
					t.Errorf("group %q session repeats %q", name, u)
				}
				seen[u] = true
			}
		}

		byLogs := GroupByLogs(groups)
		wantGroupSets := map[string]GroupSet{}
		for name, g := range groups {
			for u := range g.LogURLs {
				if wantGroupSets[u] == nil {
					wantGroupSets[u] = GroupSet{}
				}
				wantGroupSets[u][name] = true
			}
		}
		if !reflect.DeepEqual(byLogs, wantGroupSets) {
			t.Errorf("GroupByLogs mismatch:\n got %v\nwant %v", byLogs, wantGroupSets)
		}
		if got := groups.TotalLogs(); got != len(byLogs) {
			t.Errorf("TotalLogs = %d, want %d distinct logs", got, len(byLogs))
		}
	})

	t.Run("AppleSingleGroup", func(t *testing.T) {
		groups, err := AppleCTPolicy{}.LogsByGroup(cert, ll)
		if err != nil {
			t.Fatalf("Apple LogsByGroup: unexpected error: %v", err)
		}
		if got := groups.TotalLogs(); got != len(groups[BaseName].LogURLs) {
			t.Errorf("Apple TotalLogs = %d, want %d", got, len(groups[BaseName].LogURLs))
		}
	})
}

// TestSatisfiabilityOrderIndependent ensures the success/failure verdict does
// not depend on map iteration order: run the unsatisfiable cases repeatedly so
// a flaky ordering-dependent implementation cannot hide the error.
func TestSatisfiabilityOrderIndependent(t *testing.T) {
	cert := policyCert(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)) // 60 months -> 5 SCTs
	for range 25 {
		// Chrome with one operator log missing: the operator-group error must
		// surface deterministically.
		requireSatisfiabilityError(t, ChromeCTPolicy{}, cert, customLogList(4, 0), "Non-Google-operated", 0)
		// Apple with four logs for a quota of five: the base-group error must
		// surface deterministically.
		requireSatisfiabilityError(t, AppleCTPolicy{}, cert, customLogList(2, 2), BaseName, 4)
	}
}
