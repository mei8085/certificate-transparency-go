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
	"fmt"
	"sort"
	"strings"
)

// SupplementalPlan is one alternative set of additional Logs that, if every
// one of them returns an SCT, makes a partially-satisfied policy compliant.
//
// A plan only ever names Logs that do not already have a successful SCT. Logs
// that already returned an SCT are reused through their identity (their URL)
// instead of being requested again, so submitting to the Logs of a plan can
// never double-count an existing commitment as a new one.
type SupplementalPlan struct {
	// LogURLs lists, in ascending order, the Logs that still have to return an
	// SCT for every Log-group of the policy to reach its MinInclusions. The
	// order is stable across calls and independent of map iteration order.
	LogURLs []string
}

// GroupShortfall describes a Log-group that cannot reach its MinInclusions
// even if every remaining Log of the group is submitted to.
type GroupShortfall struct {
	// GroupName is the name of the Log-group.
	GroupName string
	// MinInclusions is the group's required number of inclusions.
	MinInclusions int
	// Satisfied is the number of distinct Logs of the group that already have
	// a successful SCT.
	Satisfied int
	// Missing is the number of further inclusions the group still needs,
	// i.e. MinInclusions - Satisfied.
	Missing int
	// Available is the number of distinct Logs of the group that do not have a
	// successful SCT yet and could still be submitted to.
	Available int
}

// String returns a stable, human-readable description of the shortfall.
func (s GroupShortfall) String() string {
	return fmt.Sprintf("log-group %q requires %d inclusion(s), has %d, needs %d more, but only %d Log(s) remain to submit to",
		s.GroupName, s.MinInclusions, s.Satisfied, s.Missing, s.Available)
}

// UnsatisfiablePolicyError is returned when at least one Log-group cannot
// reach its MinInclusions no matter which additional Logs are submitted to.
//
// The error always lists the offending group, how many inclusions it already
// has, how many it still needs and how many candidate Logs are left, so that
// callers can tell a policy that is merely incomplete apart from one that is
// impossible to satisfy with the available Log list.
type UnsatisfiablePolicyError struct {
	// Shortfalls holds one entry per group that cannot be satisfied, ordered
	// by group name.
	Shortfalls []GroupShortfall
}

// Error implements the error interface.
func (e *UnsatisfiablePolicyError) Error() string {
	parts := make([]string, len(e.Shortfalls))
	for i, s := range e.Shortfalls {
		parts[i] = s.String()
	}
	return "policy cannot be satisfied by further submissions: " + strings.Join(parts, "; ")
}

// RemainingInclusions reports, for every Log-group of the policy, how many
// further distinct Log submissions are needed to reach the group's
// MinInclusions.
//
// Successful Logs are matched by identity (URL) and count once towards every
// group that contains them, so overlapping groups are accounted for exactly.
// Repeated entries in succeededLogURLs are counted once, and Logs absent from
// a group never reduce its requirement. Satisfied groups report 0.
func (groups LogPolicyData) RemainingInclusions(succeededLogURLs []string) map[string]int {
	succeeded := distinctLogURLs(succeededLogURLs)
	remaining := make(map[string]int, len(groups))
	for name, g := range groups {
		if g == nil {
			remaining[name] = 0
			continue
		}
		satisfied := 0
		for logURL := range g.LogURLs {
			if succeeded[logURL] {
				satisfied++
			}
		}
		remaining[name] = max(0, g.MinInclusions-satisfied)
	}
	return remaining
}

// MinimalSupplementPlans returns every minimal (irredundant) set of Logs that
// would complete the policy, given the Logs that already returned an SCT.
//
// Each returned plan satisfies all groups' requirements simultaneously:
// for every group, the number of distinct plan Logs belonging to the group,
// plus the number of already-successful distinct Logs of the group, is at
// least the group's MinInclusions. Overlapping groups are handled exactly:
// a successful Log counts towards every group containing it, and a plan Log
// may likewise serve several groups at once.
//
// Plans are minimal in the inclusion sense: no plan can be shrunk and still
// satisfy the policy. Consequently the result contains alternatives of
// different sizes whenever an overlapping group can be covered by a single
// Log (e.g. one Log belonging to two groups) or by several Logs that each
// cover one of them. Only plans that are minimal are returned; supersets of a
// valid plan are omitted. All such minimal plans are enumerated, so a caller
// can choose any of them.
//
// Plans never contain a Log that is already present in succeededLogURLs, and
// contain each Log at most once. Callers may therefore pick any plan and
// submit to its Logs; after any of those submissions succeed, calling this
// function again with the enlarged set of successful Logs yields the plans
// for the remaining work without re-counting any Log.
//
// Output is deterministic: each plan's LogURLs are sorted, and the plans
// themselves are sorted lexicographically, independent of Go map iteration
// order.
//
// If a group can no longer reach its MinInclusions even when every remaining
// Log of that group is submitted to, no plans are returned and the error is an
// *UnsatisfiablePolicyError naming every such group together with its current
// state.
//
// When the successful Logs already satisfy the policy, the plan list is empty
// and the error is nil.
func MinimalSupplementPlans(groups LogPolicyData, succeededLogURLs []string) ([]SupplementalPlan, error) {
	succeeded := distinctLogURLs(succeededLogURLs)

	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)

	solver := supplementSolver{
		member:     make(map[string][]int),
		chosenLogs: make(map[string]bool),
		skip:       make(map[string]bool),
	}
	var shortfalls []GroupShortfall
	for _, name := range names {
		g := groups[name]
		if g == nil || g.MinInclusions <= 0 {
			// A group without a positive requirement is always satisfied and
			// cannot influence a minimal plan.
			continue
		}
		logURLs := make([]string, 0, len(g.LogURLs))
		for logURL := range g.LogURLs {
			logURLs = append(logURLs, logURL)
		}
		sort.Strings(logURLs)

		satisfied := 0
		candidates := make([]string, 0, len(logURLs))
		for _, logURL := range logURLs {
			if succeeded[logURL] {
				satisfied++
			} else {
				candidates = append(candidates, logURL)
			}
		}
		missing := g.MinInclusions - satisfied
		if missing <= 0 {
			continue
		}
		if len(candidates) < missing {
			shortfalls = append(shortfalls, GroupShortfall{
				GroupName:     name,
				MinInclusions: g.MinInclusions,
				Satisfied:     satisfied,
				Missing:       missing,
				Available:     len(candidates),
			})
			continue
		}

		idx := len(solver.groups)
		solver.groups = append(solver.groups, supplementGroup{
			name:       name,
			missing:    missing,
			candidates: candidates,
		})
		for _, logURL := range candidates {
			solver.member[logURL] = append(solver.member[logURL], idx)
		}
	}
	if len(shortfalls) > 0 {
		return nil, &UnsatisfiablePolicyError{Shortfalls: shortfalls}
	}
	if len(solver.groups) == 0 {
		// The successful Logs already satisfy the whole policy: nothing left to
		// submit, and no plan is needed.
		return nil, nil
	}

	solver.needed = make([]int, len(solver.groups))
	solver.counts = make([]int, len(solver.groups))
	for i, g := range solver.groups {
		solver.needed[i] = g.missing
	}
	solver.search()

	sortPlans(solver.plans)
	return solver.plans, nil
}

// MinimalSupplementPlans is the method form of the package-level
// MinimalSupplementPlans function.
func (groups LogPolicyData) MinimalSupplementPlans(succeededLogURLs []string) ([]SupplementalPlan, error) {
	return MinimalSupplementPlans(groups, succeededLogURLs)
}

// distinctLogURLs converts a list of Log URLs into a set, collapsing repeated
// entries so that a Log identity is counted at most once.
func distinctLogURLs(logURLs []string) map[string]bool {
	set := make(map[string]bool, len(logURLs))
	for _, logURL := range logURLs {
		set[logURL] = true
	}
	return set
}

// supplementGroup is a Log-group that still lacks inclusions, restricted to
// the Logs that may still receive a submission.
type supplementGroup struct {
	name       string
	missing    int
	candidates []string // sorted, all distinct
}

// supplementSolver searches for all minimal plans with a deterministic
// include/exclude decision tree: at each node it picks one deficient group and
// one undecided candidate of that group, then explores including and excluding
// that Log. Choosing the smallest undecided candidate of the most constrained
// group keeps the enumeration canonical (each candidate set is reached through
// a single path) and avoids reordering duplicates.
type supplementSolver struct {
	groups []supplementGroup
	// member maps a candidate Log URL to the indices of the groups containing
	// it, in ascending order.
	member map[string][]int
	// needed holds each group's outstanding requirement (minimum inclusions).
	needed []int
	// counts holds, per group, how many chosen Logs belong to the group.
	counts []int
	// chosen is the current partial plan; chosenLogs is its set view and skip
	// records candidates already decided against.
	chosen     []string
	chosenLogs map[string]bool
	skip       map[string]bool

	plans []SupplementalPlan
}

// search explores the subtree rooted at the current partial plan.
func (s *supplementSolver) search() {
	if s.complete() {
		// Extending a satisfying set can never be minimal, so record and stop.
		if s.minimal() {
			s.plans = append(s.plans, SupplementalPlan{LogURLs: append([]string(nil), s.chosen...)})
		}
		return
	}

	// Pick the most constrained deficient group (fewest undecided candidates,
	// ties broken by group order, which follows sorted group names).
	bestGroup := -1
	bestURL := ""
	bestUndecided := 0
	for i, g := range s.groups {
		deficit := s.needed[i] - s.counts[i]
		if deficit <= 0 {
			continue
		}
		undecided := 0
		first := ""
		for _, logURL := range g.candidates {
			if s.chosenLogs[logURL] || s.skip[logURL] {
				continue
			}
			if undecided == 0 {
				first = logURL
			}
			undecided++
		}
		if undecided < deficit {
			// This group can no longer be completed on this branch.
			return
		}
		if bestGroup == -1 || undecided < bestUndecided {
			bestGroup, bestURL, bestUndecided = i, first, undecided
		}
	}
	if bestGroup == -1 {
		return
	}

	// Branch 1: submit to bestURL.
	s.chosen = append(s.chosen, bestURL)
	s.chosenLogs[bestURL] = true
	for _, gi := range s.member[bestURL] {
		s.counts[gi]++
	}
	s.search()
	for _, gi := range s.member[bestURL] {
		s.counts[gi]--
	}
	delete(s.chosenLogs, bestURL)
	s.chosen = s.chosen[:len(s.chosen)-1]

	// Branch 2: do not submit to bestURL.
	s.skip[bestURL] = true
	s.search()
	delete(s.skip, bestURL)
}

// complete reports whether the current partial plan meets every requirement.
func (s *supplementSolver) complete() bool {
	for i, need := range s.needed {
		if s.counts[i] < need {
			return false
		}
	}
	return true
}

// minimal reports whether every chosen Log is necessary, i.e. dropping any one
// of them would leave at least one group short. Only minimal plans are
// reported, which keeps supersets of valid plans out of the result.
func (s *supplementSolver) minimal() bool {
	for _, logURL := range s.chosen {
		redundant := true
		for i, need := range s.needed {
			remaining := s.counts[i]
			for _, gi := range s.member[logURL] {
				if gi == i {
					remaining--
					break
				}
			}
			if remaining < need {
				redundant = false
				break
			}
		}
		if redundant {
			return false
		}
	}
	return true
}

// sortPlans orders plans lexicographically by their Log URL lists so that the
// output is stable, and sorts each plan's Logs.
func sortPlans(plans []SupplementalPlan) {
	for i := range plans {
		sort.Strings(plans[i].LogURLs)
	}
	sort.Slice(plans, func(i, j int) bool {
		a, b := plans[i].LogURLs, plans[j].LogURLs
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
}
