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

package ctpolicy

import (
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func supplementGroupInfo(name string, minInclusions int, logURLs ...string) *LogGroupInfo {
	g := &LogGroupInfo{
		Name:          name,
		LogURLs:       make(map[string]bool),
		LogWeights:    make(map[string]float32),
		MinInclusions: minInclusions,
	}
	for _, u := range logURLs {
		g.LogURLs[u] = true
		g.LogWeights[u] = 1.0
	}
	return g
}

func planURLs(plans []SupplementalPlan) [][]string {
	out := make([][]string, len(plans))
	for i, p := range plans {
		out[i] = append([]string(nil), p.LogURLs...)
	}
	return out
}

func TestMinimalSupplementPlansSingleGroup(t *testing.T) {
	groups := LogPolicyData{
		"g": supplementGroupInfo("g", 2, "a", "b", "c"),
	}
	got, err := MinimalSupplementPlans(groups, nil)
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{{"a", "b"}, {"a", "c"}, {"b", "c"}}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansReusesSuccessfulLogs(t *testing.T) {
	groups := LogPolicyData{
		"g": supplementGroupInfo("g", 2, "a", "b", "c"),
	}
	got, err := MinimalSupplementPlans(groups, []string{"a"})
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{{"b"}, {"c"}}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansAlreadySatisfied(t *testing.T) {
	tests := []struct {
		name      string
		groups    LogPolicyData
		succeeded []string
	}{
		{
			name:      "NoGroups",
			groups:    LogPolicyData{},
			succeeded: nil,
		},
		{
			name:      "Satisfied",
			groups:    LogPolicyData{"g": supplementGroupInfo("g", 2, "a", "b")},
			succeeded: []string{"a", "b"},
		},
		{
			name:      "ZeroRequirement",
			groups:    LogPolicyData{"g": supplementGroupInfo("g", 0, "a")},
			succeeded: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MinimalSupplementPlans(tc.groups, tc.succeeded)
			if err != nil {
				t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
			}
			if len(got) != 0 {
				t.Errorf("MinimalSupplementPlans() = %v, want no plans", planURLs(got))
			}
		})
	}
}

func chromeLikeGroups() LogPolicyData {
	return LogPolicyData{
		"Google-operated":     supplementGroupInfo("Google-operated", 1, "g1", "g2"),
		"Non-Google-operated": supplementGroupInfo("Non-Google-operated", 1, "n1", "n2"),
		BaseName: supplementGroupInfo(BaseName, 2,
			"g1", "g2", "n1", "n2"),
	}
}

func TestMinimalSupplementPlansOverlap(t *testing.T) {
	got, err := MinimalSupplementPlans(chromeLikeGroups(), nil)
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	// One Google-operated and one non-Google-operated Log simultaneously cover
	// the two operator groups and the two inclusions of the base group.
	want := [][]string{
		{"g1", "n1"},
		{"g1", "n2"},
		{"g2", "n1"},
		{"g2", "n2"},
	}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansOverlapWithSuccessfulLog(t *testing.T) {
	// g1 already succeeded: it keeps satisfying the Google-operated group and
	// counts towards the base group, so only the non-Google side and one more
	// base inclusion are missing.
	got, err := MinimalSupplementPlans(chromeLikeGroups(), []string{"g1"})
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{{"n1"}, {"n2"}}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansPartialRemaining(t *testing.T) {
	// Base needs two more inclusions while both operator groups are satisfied
	// by successful Logs; every pair of remaining Logs is a minimal plan.
	groups := LogPolicyData{
		"Google-operated":     supplementGroupInfo("Google-operated", 1, "g1", "g2", "g3"),
		"Non-Google-operated": supplementGroupInfo("Non-Google-operated", 1, "n1", "n2"),
		BaseName:              supplementGroupInfo(BaseName, 4, "g1", "g2", "g3", "n1", "n2"),
	}
	got, err := MinimalSupplementPlans(groups, []string{"g1", "n1"})
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{
		{"g2", "g3"},
		{"g2", "n2"},
		{"g3", "n2"},
	}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansRejectsRedundantPlans(t *testing.T) {
	// One inclusion is enough, so single-Log plans are minimal while any pair
	// of Logs is a redundant superset and must not be reported.
	groups := LogPolicyData{
		"g": supplementGroupInfo("g", 1, "a", "b"),
	}
	got, err := MinimalSupplementPlans(groups, nil)
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{{"a"}, {"b"}}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansSharedLogCoversGroups(t *testing.T) {
	// "shared" alone covers all three groups with one inclusion each. The pair
	// {a1,b1} is also minimal: a1 is the only Log satisfying group "a" without
	// "shared", and b1 is likewise needed for group "b". Supersets of either
	// (e.g. shared+a1+b1) are not minimal and must be omitted.
	groups := LogPolicyData{
		"a":      supplementGroupInfo("a", 1, "shared", "a1"),
		"b":      supplementGroupInfo("b", 1, "shared", "b1"),
		BaseName: supplementGroupInfo(BaseName, 1, "shared", "a1", "b1"),
	}
	got, err := MinimalSupplementPlans(groups, nil)
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{{"a1", "b1"}, {"shared"}}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansDuplicateSuccessesCountOnce(t *testing.T) {
	groups := LogPolicyData{
		"g": supplementGroupInfo("g", 2, "a", "b", "c"),
	}
	got, err := MinimalSupplementPlans(groups, []string{"a", "a", "a"})
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{{"b"}, {"c"}}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansUnknownSuccessIgnored(t *testing.T) {
	groups := LogPolicyData{
		"g": supplementGroupInfo("g", 1, "a"),
	}
	got, err := MinimalSupplementPlans(groups, []string{"not-in-group"})
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	want := [][]string{{"a"}}
	if !reflect.DeepEqual(planURLs(got), want) {
		t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
	}
}

func TestMinimalSupplementPlansUnsatisfiable(t *testing.T) {
	tests := []struct {
		name         string
		groups       LogPolicyData
		succeeded    []string
		wantGroup    string
		wantMissing  int
		wantAvail    int
		wantSatisf   int
		wantMinInclu int
	}{
		{
			name:         "TooFewLogs",
			groups:       LogPolicyData{"g": supplementGroupInfo("g", 2, "a")},
			wantGroup:    "g",
			wantMissing:  2,
			wantAvail:    1,
			wantSatisf:   0,
			wantMinInclu: 2,
		},
		{
			name:         "SuccessLeavesTooFew",
			groups:       LogPolicyData{"g": supplementGroupInfo("g", 2, "a")},
			succeeded:    []string{"a"},
			wantGroup:    "g",
			wantMissing:  1,
			wantAvail:    0,
			wantSatisf:   1,
			wantMinInclu: 2,
		},
		{
			name: "OverlapCannotCoverOperatorGroup",
			groups: LogPolicyData{
				"Google-operated": supplementGroupInfo("Google-operated", 1),
				BaseName:          supplementGroupInfo(BaseName, 1, "n1"),
			},
			wantGroup:    "Google-operated",
			wantMissing:  1,
			wantAvail:    0,
			wantSatisf:   0,
			wantMinInclu: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MinimalSupplementPlans(tc.groups, tc.succeeded)
			if err == nil {
				t.Fatalf("MinimalSupplementPlans() = %v, want error", planURLs(got))
			}
			if got != nil {
				t.Errorf("MinimalSupplementPlans() returned plans %v alongside an error", planURLs(got))
			}
			var unsatisfiable *UnsatisfiablePolicyError
			if !errors.As(err, &unsatisfiable) {
				t.Fatalf("error %v is not *UnsatisfiablePolicyError", err)
			}
			if len(unsatisfiable.Shortfalls) != 1 {
				t.Fatalf("got %d shortfalls, want 1: %v", len(unsatisfiable.Shortfalls), unsatisfiable.Shortfalls)
			}
			s := unsatisfiable.Shortfalls[0]
			if s.GroupName != tc.wantGroup || s.Missing != tc.wantMissing || s.Available != tc.wantAvail ||
				s.Satisfied != tc.wantSatisf || s.MinInclusions != tc.wantMinInclu {
				t.Errorf("shortfall = %+v, want group=%q min=%d satisfied=%d missing=%d available=%d",
					s, tc.wantGroup, tc.wantMinInclu, tc.wantSatisf, tc.wantMissing, tc.wantAvail)
			}
			// The message must name the group and explain the shortage.
			for _, want := range []string{tc.wantGroup, "requires", "remain"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err.Error(), want)
				}
			}
		})
	}
}

func TestMinimalSupplementPlansReportsAllShortfalls(t *testing.T) {
	groups := LogPolicyData{
		"a": supplementGroupInfo("a", 2, "a1"),
		"b": supplementGroupInfo("b", 2, "b1"),
	}
	_, err := MinimalSupplementPlans(groups, nil)
	var unsatisfiable *UnsatisfiablePolicyError
	if !errors.As(err, &unsatisfiable) {
		t.Fatalf("error %v is not *UnsatisfiablePolicyError", err)
	}
	var names []string
	for _, s := range unsatisfiable.Shortfalls {
		names = append(names, s.GroupName)
	}
	if want := []string{"a", "b"}; !reflect.DeepEqual(names, want) {
		t.Errorf("shortfall groups = %v, want %v", names, want)
	}
}

func TestMinimalSupplementPlansDeterministic(t *testing.T) {
	groups := LogPolicyData{
		"g1": supplementGroupInfo("g1", 2, "a", "b", "c", "d", "e"),
		"g2": supplementGroupInfo("g2", 1, "c", "d", "f", "g"),
		BaseName: supplementGroupInfo(BaseName, 3,
			"a", "b", "c", "d", "e", "f", "g"),
	}
	first, err := MinimalSupplementPlans(groups, nil)
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	// The result must not depend on map iteration order.
	for i := 0; i < 20; i++ {
		got, err := MinimalSupplementPlans(groups, nil)
		if err != nil {
			t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
		}
		if !reflect.DeepEqual(got, first) {
			t.Fatalf("iteration %d: plans changed:\n got %v\nwant %v", i, planURLs(got), planURLs(first))
		}
	}
	// Each plan must itself be sorted, and the plans lexicographically ordered.
	for i, p := range planURLs(first) {
		if !sort.StringsAreSorted(p) {
			t.Errorf("plan %d %v is not sorted", i, p)
		}
		if i > 0 {
			if compareStringSlices(planURLs(first)[i-1], p) >= 0 {
				t.Errorf("plans not strictly ordered at %d: %v then %v", i, planURLs(first)[i-1], p)
			}
		}
	}
}

func compareStringSlices(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// satisfies reports whether the union of already-successful Logs and the plan
// meets every group's MinInclusions.
func satisfies(groups LogPolicyData, succeeded []string, plan []string) bool {
	covered := map[string]bool{}
	for _, u := range succeeded {
		covered[u] = true
	}
	for _, u := range plan {
		covered[u] = true
	}
	for _, g := range groups {
		if g == nil {
			continue
		}
		n := 0
		for u := range g.LogURLs {
			if covered[u] {
				n++
			}
		}
		if n < g.MinInclusions {
			return false
		}
	}
	return true
}

func TestMinimalSupplementPlansAllPlansSatisfyPolicy(t *testing.T) {
	tests := []struct {
		name      string
		groups    LogPolicyData
		succeeded []string
	}{
		{name: "SingleGroup", groups: LogPolicyData{"g": supplementGroupInfo("g", 2, "a", "b", "c", "d")}},
		{name: "ChromeLike", groups: chromeLikeGroups(), succeeded: []string{"g1"}},
		{
			name: "ThreeOverlappingGroups",
			groups: LogPolicyData{
				"x":      supplementGroupInfo("x", 2, "a", "b", "c"),
				"y":      supplementGroupInfo("y", 1, "b", "c", "d"),
				BaseName: supplementGroupInfo(BaseName, 3, "a", "b", "c", "d"),
			},
			succeeded: []string{"a"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plans, err := MinimalSupplementPlans(tc.groups, tc.succeeded)
			if err != nil {
				t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
			}
			if len(plans) == 0 {
				t.Fatalf("MinimalSupplementPlans() returned no plans")
			}
			succeededSet := map[string]bool{}
			for _, u := range tc.succeeded {
				succeededSet[u] = true
			}
			for _, plan := range plans {
				if len(plan.LogURLs) == 0 {
					t.Errorf("plan %v is empty", plan.LogURLs)
				}
				seen := map[string]bool{}
				for _, u := range plan.LogURLs {
					if succeededSet[u] {
						t.Errorf("plan %v re-uses already-successful Log %q", plan.LogURLs, u)
					}
					if seen[u] {
						t.Errorf("plan %v repeats Log %q", plan.LogURLs, u)
					}
					seen[u] = true
				}
				if !satisfies(tc.groups, tc.succeeded, plan.LogURLs) {
					t.Errorf("plan %v does not satisfy the policy", plan.LogURLs)
				}
				// Minimality: dropping any single Log must break satisfaction.
				for i := range plan.LogURLs {
					reduced := append([]string(nil), plan.LogURLs[:i]...)
					reduced = append(reduced, plan.LogURLs[i+1:]...)
					if satisfies(tc.groups, tc.succeeded, reduced) {
						t.Errorf("plan %v is not minimal: %v already suffices", plan.LogURLs, reduced)
					}
				}
				// Completeness of irredundant plans: replacing a plan Log by any
				// other Log not in the plan cannot yield another irredundant plan
				// that is a proper superset; at minimum, every plan must be
				// distinct.
			}
			for i := 0; i < len(plans); i++ {
				for j := i + 1; j < len(plans); j++ {
					if reflect.DeepEqual(plans[i].LogURLs, plans[j].LogURLs) {
						t.Errorf("duplicate plan %v", plans[i].LogURLs)
					}
				}
			}
		})
	}
}

func TestMinimalSupplementPlansIdempotentRecompute(t *testing.T) {
	groups := chromeLikeGroups()
	plans, err := MinimalSupplementPlans(groups, nil)
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	for _, plan := range plans {
		// Pretend every Log of the plan returned an SCT; the policy must now be
		// fully satisfied and a recomputation must not report the same Logs as
		// still outstanding commitments.
		remaining, err := MinimalSupplementPlans(groups, plan.LogURLs)
		if err != nil {
			t.Fatalf("recompute after plan %v: unexpected error: %v", plan.LogURLs, err)
		}
		if len(remaining) != 0 {
			t.Errorf("recompute after plan %v = %v, want no further plans", plan.LogURLs, planURLs(remaining))
		}
	}
}

func TestLogPolicyDataMethodMatchesFunction(t *testing.T) {
	groups := chromeLikeGroups()
	fromFunc, err := MinimalSupplementPlans(groups, []string{"g1"})
	if err != nil {
		t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
	}
	fromMethod, err := groups.MinimalSupplementPlans([]string{"g1"})
	if err != nil {
		t.Fatalf("LogPolicyData.MinimalSupplementPlans() unexpected error: %v", err)
	}
	if !reflect.DeepEqual(fromFunc, fromMethod) {
		t.Errorf("method = %v, function = %v", planURLs(fromMethod), planURLs(fromFunc))
	}
}

func TestRemainingInclusions(t *testing.T) {
	tests := []struct {
		name      string
		groups    LogPolicyData
		succeeded []string
		want      map[string]int
	}{
		{
			name:      "Empty",
			groups:    LogPolicyData{},
			succeeded: nil,
			want:      map[string]int{},
		},
		{
			name:      "NoSuccesses",
			groups:    chromeLikeGroups(),
			succeeded: nil,
			want:      map[string]int{"Google-operated": 1, "Non-Google-operated": 1, BaseName: 2},
		},
		{
			name:      "OverlapSharedSuccess",
			groups:    chromeLikeGroups(),
			succeeded: []string{"g1"},
			want:      map[string]int{"Google-operated": 0, "Non-Google-operated": 1, BaseName: 1},
		},
		{
			name:      "DuplicateSuccessesCountOnce",
			groups:    chromeLikeGroups(),
			succeeded: []string{"g1", "g1", "n1"},
			want:      map[string]int{"Google-operated": 0, "Non-Google-operated": 0, BaseName: 0},
		},
		{
			name:      "FullySatisfied",
			groups:    LogPolicyData{"g": supplementGroupInfo("g", 2, "a", "b", "c")},
			succeeded: []string{"a", "b", "c"},
			want:      map[string]int{"g": 0},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.groups.RemainingInclusions(tc.succeeded)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("RemainingInclusions(%v) = %v, want %v", tc.succeeded, got, tc.want)
			}
		})
	}
}

// bruteForceMinimalPlans enumerates all subsets of candidates that together
// with succeeded satisfy the policy, then keeps only the inclusion-minimal
// ones. It is an independent oracle for cross-checking MinimalSupplementPlans
// on small inputs.
func bruteForceMinimalPlans(groups LogPolicyData, succeeded, candidates []string) [][]string {
	var satisfying [][]string
	for mask := 0; mask < 1<<len(candidates); mask++ {
		var subset []string
		for i, u := range candidates {
			if mask&(1<<i) != 0 {
				subset = append(subset, u)
			}
		}
		if satisfies(groups, succeeded, subset) {
			satisfying = append(satisfying, subset)
		}
	}
	var minimal [][]string
	for _, s := range satisfying {
		isMinimal := true
		for _, t := range satisfying {
			if len(t) < len(s) && isSubset(t, s) {
				isMinimal = false
				break
			}
		}
		if isMinimal {
			// Canonicalise each plan to a sorted slice.
			canon := append([]string(nil), s...)
			sort.Strings(canon)
			if canon == nil {
				canon = []string{}
			}
			minimal = append(minimal, canon)
		}
	}
	// Deduplicate and sort for comparison.
	seen := map[string]bool{}
	var unique [][]string
	for _, m := range minimal {
		key := strings.Join(m, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, m)
	}
	sort.Slice(unique, func(i, j int) bool { return compareStringSlices(unique[i], unique[j]) < 0 })
	return unique
}

func isSubset(a, b []string) bool {
	set := map[string]bool{}
	for _, u := range b {
		set[u] = true
	}
	for _, u := range a {
		if !set[u] {
			return false
		}
	}
	return true
}

func TestMinimalSupplementPlansMatchesBruteForce(t *testing.T) {
	tests := []struct {
		name      string
		groups    LogPolicyData
		succeeded []string
	}{
		{name: "SingleGroup", groups: LogPolicyData{"g": supplementGroupInfo("g", 2, "a", "b", "c")}},
		{name: "SingleGroupSomeSuccess", groups: LogPolicyData{"g": supplementGroupInfo("g", 2, "a", "b", "c")}, succeeded: []string{"b"}},
		{name: "ChromeLike", groups: chromeLikeGroups()},
		{name: "ChromeLikeOneSuccess", groups: chromeLikeGroups(), succeeded: []string{"g1"}},
		{
			name: "ChainLike",
			groups: LogPolicyData{
				"x":      supplementGroupInfo("x", 1, "shared", "x1"),
				"y":      supplementGroupInfo("y", 2, "shared", "y1", "y2"),
				BaseName: supplementGroupInfo(BaseName, 2, "shared", "x1", "y1", "y2"),
			},
		},
		{
			name: "ThreeGroups",
			groups: LogPolicyData{
				"a":      supplementGroupInfo("a", 2, "p", "q", "r"),
				"b":      supplementGroupInfo("b", 1, "q", "s"),
				BaseName: supplementGroupInfo(BaseName, 2, "p", "q", "r", "s"),
			},
			succeeded: []string{"p"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MinimalSupplementPlans(tc.groups, tc.succeeded)
			if err != nil {
				t.Fatalf("MinimalSupplementPlans() unexpected error: %v", err)
			}
			candidateSet := map[string]bool{}
			for _, g := range tc.groups {
				for u := range g.LogURLs {
					candidateSet[u] = true
				}
			}
			for _, u := range tc.succeeded {
				delete(candidateSet, u)
			}
			var candidates []string
			for u := range candidateSet {
				candidates = append(candidates, u)
			}
			sort.Strings(candidates)
			want := bruteForceMinimalPlans(tc.groups, tc.succeeded, candidates)
			if !reflect.DeepEqual(planURLs(got), want) {
				t.Errorf("MinimalSupplementPlans() = %v, want %v", planURLs(got), want)
			}
		})
	}
}
