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
	"crypto/sha256"
	"reflect"
	"testing"
)

// idOf returns the SHA-256 hash of the given bytes. Test key material does not
// need to be a real DER key: the diff only compares identity and key bytes.
func idOf(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func rfcLog(operator, desc, key, url string, state *LogStates) *Log {
	return &Log{
		Description: desc,
		LogID:       idOf([]byte(key)),
		Key:         []byte(key),
		URL:         url,
		MMD:         86400,
		State:       state,
	}
}

func tiledLog(operator, desc, key, submission, monitoring string, state *LogStates) *TiledLog {
	return &TiledLog{
		Description:   desc,
		LogID:         idOf([]byte(key)),
		Key:           []byte(key),
		SubmissionURL: submission,
		MonitoringURL: monitoring,
		MMD:           86400,
		State:         state,
	}
}

func listWithLogs(operators ...*Operator) *LogList {
	return &LogList{Version: "test", Operators: operators}
}

func opWithLogs(name string, logs []*Log, tiled []*TiledLog) *Operator {
	return &Operator{Name: name, Email: []string{name + "@example.com"}, Logs: logs, TiledLogs: tiled}
}

func usableState() *LogStates {
	return &LogStates{Usable: &LogState{}}
}

func retiredState() *LogStates {
	return &LogStates{Retired: &LogState{}}
}

// diffByID indexes the result by the hex of the identity it concerns. Ambiguous
// diffs whose candidates disagree on identity are keyed by the first old
// candidate identity.
func diffsByID(d LogListDiff) map[string]*LogDiff {
	out := make(map[string]*LogDiff)
	for i := range d.Diffs {
		out[string(d.Diffs[i].LogID())] = &d.Diffs[i]
	}
	return out
}

func findChange(changes []AttributeChange, attr string) *AttributeChange {
	for i := range changes {
		if changes[i].Attribute == attr {
			return &changes[i]
		}
	}
	return nil
}

func TestDiffLogLists_UnchangedAndRenamed(t *testing.T) {
	old := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Steady", "key-steady", "https://steady.example/", usableState()),
		rfcLog("OpA", "Old Name", "key-rename", "https://rename.example/", usableState()),
	}, nil))
	newList := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Steady", "key-steady", "https://steady.example", usableState()),
		rfcLog("OpA", "New Name", "key-rename", "https://rename.example/", usableState()),
	}, nil))

	diff := DiffLogLists(old, newList)
	byID := diffsByID(diff)

	steady := byID[string(idOf([]byte("key-steady")))]
	if steady == nil || steady.Type != UnchangedDiff {
		t.Fatalf("steady log: got %v, want unchanged", steady)
	}
	if len(steady.Changes) != 0 {
		t.Errorf("steady log changes = %v, want none (trailing slash must not count)", steady.Changes)
	}

	renamed := byID[string(idOf([]byte("key-rename")))]
	if renamed == nil || renamed.Type != RenamedDiff {
		t.Fatalf("renamed log: got %v, want renamed", renamed)
	}
	// A rename must keep the same cryptographic identity: old and new key bytes
	// are equal, so historical SCTs verify with the same key.
	if string(renamed.Old.Key()) != string(renamed.New.Key()) {
		t.Errorf("renamed log key changed: old=%q new=%q", renamed.Old.Key(), renamed.New.Key())
	}
	c := findChange(renamed.Changes, "description")
	if c == nil || c.OldValue != "Old Name" || c.NewValue != "New Name" ||
		c.OldSource != "OpA" || c.NewSource != "OpA" {
		t.Errorf("description change not preserved with source: %+v", c)
	}
}

func TestDiffLogLists_EndpointAndOperatorChanges(t *testing.T) {
	old := listWithLogs(
		opWithLogs("OpA", []*Log{
			rfcLog("OpA", "Moved", "key-moved", "https://old.example/", usableState()),
			rfcLog("OpA", "Handed Over", "key-handover", "https://handover.example/", usableState()),
		}, nil))
	newList := listWithLogs(
		opWithLogs("OpA", []*Log{
			rfcLog("OpA", "Moved", "key-moved", "https://new.example/", usableState()),
		}, nil),
		opWithLogs("OpB", []*Log{
			rfcLog("OpB", "Handed Over", "key-handover", "https://handover.example/", usableState()),
		}, nil))

	diff := DiffLogLists(old, newList)
	byID := diffsByID(diff)

	moved := byID[string(idOf([]byte("key-moved")))]
	if moved == nil || moved.Type != EndpointChangedDiff {
		t.Fatalf("moved log: got %v, want endpoint_changed", moved)
	}
	c := findChange(moved.Changes, "url")
	if c == nil || c.OldValue != "https://old.example" || c.NewValue != "https://new.example" {
		t.Errorf("url change not preserved: %+v", c)
	}
	if c.OldSource != "OpA" || c.NewSource != "OpA" {
		t.Errorf("endpoint change source not preserved: %+v", c)
	}

	handover := byID[string(idOf([]byte("key-handover")))]
	if handover == nil || handover.Type != OperatorChangedDiff {
		t.Fatalf("handover log: got %v, want operator_changed", handover)
	}
	c = findChange(handover.Changes, "operator")
	if c == nil || c.OldValue != "OpA" || c.NewValue != "OpB" {
		t.Errorf("operator change not preserved: %+v", c)
	}
	if handover.Old.OperatorName != "OpA" || handover.New.OperatorName != "OpB" {
		t.Errorf("operator provenance missing on records")
	}
}

func TestDiffLogLists_KeyRotationVsRename(t *testing.T) {
	// Same operator and endpoints, different key: a genuine rotation. The old
	// description is kept as well, so the cryptographic conclusion must not be
	// downgraded to a mere rename.
	old := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Rotator", "old-key", "https://rotator.example/", usableState()),
	}, nil))
	newList := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Rotator", "new-key", "https://rotator.example/", usableState()),
	}, nil))

	diff := DiffLogLists(old, newList)
	if len(diff.Diffs) != 1 {
		t.Fatalf("diffs = %d, want 1: %+v", len(diff.Diffs), diff.Diffs)
	}
	d := diff.Diffs[0]
	if d.Type != KeyRotatedDiff {
		t.Fatalf("Type = %s, want key_rotated", d.Type)
	}
	if string(d.Old.Key()) != "old-key" || string(d.New.Key()) != "new-key" {
		t.Errorf("rotation did not retain both keys: old=%q new=%q", d.Old.Key(), d.New.Key())
	}
	if c := findChange(d.Changes, "log_id"); c == nil {
		t.Errorf("log_id change not recorded on rotation")
	}

	// The rotated-out key survives for historical verification but is not a
	// current identity; only the new key is a submission target.
	keyFlags := map[string]HistoricalKey{}
	for _, k := range diff.HistoricalVerificationKeys() {
		keyFlags[string(k.Key)] = k
	}
	oldHist, ok := keyFlags["old-key"]
	if !ok || oldHist.Current {
		t.Errorf("rotated-out key must be historical-only: %+v", oldHist)
	}
	newHist, ok := keyFlags["new-key"]
	if !ok || !newHist.Current {
		t.Errorf("rotated-in key must be current: %+v", newHist)
	}
	targets := diff.CurrentSubmissionTargets()
	if len(targets) != 1 || string(targets[0].Key()) != "new-key" {
		t.Errorf("only the new identity may be a submission target, got %+v", targets)
	}

	// Contrast: same key, changed description at the same endpoint is a rename,
	// not a rotation.
	old2 := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Before Rename", "same-key", "https://x.example/", usableState()),
	}, nil))
	new2 := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "After Rename", "same-key", "https://x.example/", usableState()),
	}, nil))
	rename := DiffLogLists(old2, new2).Diffs[0]
	if rename.Type != RenamedDiff {
		t.Fatalf("rename scenario Type = %s, want renamed", rename.Type)
	}
}

func TestDiffLogLists_AddedAndRemoved(t *testing.T) {
	old := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Leaving", "key-leaving", "https://leaving.example/", retiredState()),
	}, nil))
	newList := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Joining", "key-joining", "https://joining.example/", usableState()),
	}, nil))

	diff := DiffLogLists(old, newList)
	byID := diffsByID(diff)

	removed := byID[string(idOf([]byte("key-leaving")))]
	if removed == nil || removed.Type != RemovedDiff || removed.New != nil {
		t.Fatalf("removed log conclusion wrong: %+v", removed)
	}
	added := byID[string(idOf([]byte("key-joining")))]
	if added == nil || added.Type != AddedDiff || added.Old != nil {
		t.Fatalf("added log conclusion wrong: %+v", added)
	}

	// The historical key set keeps the removed key, explicitly flagged as not
	// current; the new key is current.
	keys := diff.HistoricalVerificationKeys()
	var removedKey, addedKey *HistoricalKey
	for i := range keys {
		switch string(keys[i].Key) {
		case "key-leaving":
			removedKey = &keys[i]
		case "key-joining":
			addedKey = &keys[i]
		}
	}
	if removedKey == nil || removedKey.Current || !removedKey.Removed {
		t.Errorf("removed key not retained as historical-only: %+v", removedKey)
	}
	if addedKey == nil || !addedKey.Current || addedKey.Removed {
		t.Errorf("new key not marked current: %+v", addedKey)
	}

	// Current targets exclude the removed identity and include the new one.
	targets := diff.CurrentSubmissionTargets()
	gotIDs := map[string]bool{}
	for _, r := range targets {
		gotIDs[string(r.Key())] = true
	}
	if gotIDs["key-leaving"] {
		t.Errorf("removed log must not be a current submission target")
	}
	if !gotIDs["key-joining"] {
		t.Errorf("new log missing from current submission targets")
	}
}

func TestDiffLogLists_AmbiguousStableMatch(t *testing.T) {
	// Two old entries and two new entries share the same operator and endpoint
	// shape but use different keys: no unique rotation pairing exists.
	old := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Dup1", "old-key-1", "https://dup.example/", usableState()),
		rfcLog("OpA", "Dup2", "old-key-2", "https://dup.example/", usableState()),
	}, nil))
	newList := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Dup1", "new-key-1", "https://dup.example/", usableState()),
		rfcLog("OpA", "Dup2", "new-key-2", "https://dup.example/", usableState()),
	}, nil))

	diff := DiffLogLists(old, newList)
	if len(diff.Diffs) != 1 || diff.Diffs[0].Type != AmbiguousDiff {
		t.Fatalf("want single ambiguous diff, got %+v", diff.Diffs)
	}
	d := diff.Diffs[0]
	if len(d.OldCandidates) != 2 || len(d.NewCandidates) != 2 {
		t.Errorf("candidates not retained: old=%d new=%d", len(d.OldCandidates), len(d.NewCandidates))
	}
	// Every candidate key must survive into the historical set so no old SCT
	// becomes unverifiable due to the ambiguity, with old candidates flagged as
	// non-current and new candidates as current.
	keys := map[string]HistoricalKey{}
	for _, k := range diff.HistoricalVerificationKeys() {
		keys[string(k.Key)] = k
	}
	for _, want := range []string{"old-key-1", "old-key-2", "new-key-1", "new-key-2"} {
		if _, ok := keys[want]; !ok {
			t.Errorf("ambiguous candidate key %q missing from historical key set", want)
		}
	}
	for _, oldKey := range []string{"old-key-1", "old-key-2"} {
		if keys[oldKey].Current {
			t.Errorf("old ambiguous candidate %q must not be current", oldKey)
		}
	}
	for _, newKey := range []string{"new-key-1", "new-key-2"} {
		if !keys[newKey].Current {
			t.Errorf("new ambiguous candidate %q must be current", newKey)
		}
	}
}

func TestDiffLogLists_AmbiguousDuplicateIdentity(t *testing.T) {
	// The same LogID legitimately should be unique, but if a directory carries
	// it twice the correlation must be reported ambiguous rather than guessed.
	dupID := idOf([]byte("shared-key"))
	old := listWithLogs(opWithLogs("OpA", []*Log{
		{Description: "A", LogID: dupID, Key: []byte("shared-key"), URL: "https://a.example/", MMD: 86400, State: usableState()},
	}, nil))
	newList := listWithLogs(opWithLogs("OpA", []*Log{
		{Description: "A", LogID: dupID, Key: []byte("shared-key"), URL: "https://a.example/", MMD: 86400, State: usableState()},
		{Description: "A-copy", LogID: dupID, Key: []byte("shared-key"), URL: "https://b.example/", MMD: 86400, State: usableState()},
	}, nil))

	diff := DiffLogLists(old, newList)
	if len(diff.Diffs) != 1 || diff.Diffs[0].Type != AmbiguousDiff {
		t.Fatalf("want ambiguous diff for duplicated identity, got %+v", diff.Diffs)
	}
}

func TestDiffLogLists_TiledLogs(t *testing.T) {
	old := listWithLogs(opWithLogs("OpT", nil, []*TiledLog{
		tiledLog("OpT", "Tiled", "t-key", "https://submit.example/", "https://monitor.example/", usableState()),
	}))
	newList := listWithLogs(opWithLogs("OpT", nil, []*TiledLog{
		tiledLog("OpT", "Tiled", "t-key", "https://submit2.example/", "https://monitor.example/", usableState()),
	}))

	diff := DiffLogLists(old, newList)
	if len(diff.Diffs) != 1 {
		t.Fatalf("diffs = %+v", diff.Diffs)
	}
	d := diff.Diffs[0]
	if d.Kind != TiledLogKind || d.Type != EndpointChangedDiff {
		t.Fatalf("tiled diff = kind %s type %s, want tiled/endpoint_changed", d.Kind, d.Type)
	}
	if c := findChange(d.Changes, "submission_url"); c == nil ||
		c.OldValue != "https://submit.example" || c.NewValue != "https://submit2.example" {
		t.Errorf("submission_url change not preserved: %+v", c)
	}
}

func TestDiffLogLists_PreservesOriginalLists(t *testing.T) {
	old := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Leaving", "key-leaving", "https://leaving.example/", retiredState()),
	}, nil))
	newList := listWithLogs(opWithLogs("OpB", []*Log{
		rfcLog("OpB", "Joining", "key-joining", "https://joining.example/", usableState()),
	}, nil))

	diff := DiffLogLists(old, newList)
	if diff.OldList != old || diff.NewList != newList {
		t.Fatalf("source lists not retained verbatim")
	}
	// Records point into the original entries; mutating through the record is
	// visible on the source list, proving nothing was copied away.
	removed := diff.DiffByType(RemovedDiff)
	if len(removed) != 1 || removed[0].Old.Log != old.Operators[0].Logs[0] {
		t.Errorf("removed record does not reference the original Log entry")
	}
	// Source lists are still complete after diffing.
	if len(old.Operators[0].Logs) != 1 || len(newList.Operators[0].Logs) != 1 {
		t.Errorf("source list entries were modified")
	}
}

func TestCurrentSubmissionTargetsByStatus(t *testing.T) {
	old := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Old", "key-old", "https://old.example/", retiredState()),
	}, nil))
	newList := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Live", "key-live", "https://live.example/", usableState()),
		rfcLog("OpA", "Waiting", "key-pending", "https://pending.example/", &LogStates{Pending: &LogState{}}),
	}, nil))

	diff := DiffLogLists(old, newList)
	all := diff.CurrentSubmissionTargets()
	if len(all) != 2 {
		t.Fatalf("current targets = %d, want 2 (both present in new list)", len(all))
	}
	usable := diff.CurrentSubmissionTargetsByStatus([]LogStatus{UsableLogStatus})
	if len(usable) != 1 || usable[0].Description() != "Live" {
		t.Fatalf("usable targets = %+v, want only Live", usable)
	}
}

func TestDiffTypeAndKindStrings(t *testing.T) {
	if RenamedDiff.String() != "renamed" || KeyRotatedDiff.String() != "key_rotated" ||
		RemovedDiff.String() != "removed" || AmbiguousDiff.String() != "ambiguous" {
		t.Errorf("unexpected DiffType strings")
	}
	if RFC6962Log.String() != "rfc6962" || TiledLogKind.String() != "tiled" {
		t.Errorf("unexpected LogKind strings")
	}
}

func TestFindDiffByKeyHash(t *testing.T) {
	old := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Same", "key-same", "https://same.example/", usableState()),
	}, nil))
	newList := listWithLogs(opWithLogs("OpA", []*Log{
		rfcLog("OpA", "Same", "key-same", "https://same.example/", usableState()),
	}, nil))
	diff := DiffLogLists(old, newList)

	var hash [sha256.Size]byte
	copy(hash[:], idOf([]byte("key-same")))
	got := diff.FindDiffByKeyHash(hash)
	if got == nil || got.Type != UnchangedDiff {
		t.Fatalf("FindDiffByKeyHash = %+v, want unchanged diff", got)
	}

	var unknown [sha256.Size]byte
	if diff.FindDiffByKeyHash(unknown) != nil {
		t.Errorf("unknown hash should return nil")
	}
}

func TestDiffLogLists_OperatorHistoryAndCombinedChanges(t *testing.T) {
	old := listWithLogs(opWithLogs("OpA", []*Log{
		{
			Description: "Combo", LogID: idOf([]byte("key-combo")), Key: []byte("key-combo"),
			URL: "https://old.example/", DNS: "old.dns.example", MMD: 86400, State: usableState(),
		},
	}, nil))
	newList := listWithLogs(opWithLogs("OpB", []*Log{
		{
			Description: "Combo", LogID: idOf([]byte("key-combo")), Key: []byte("key-combo"),
			URL: "https://new.example/", DNS: "new.dns.example", MMD: 86400, State: usableState(),
			PreviousOperators: []*PreviousOperator{{Name: "OpA"}},
		},
	}, nil))

	diff := DiffLogLists(old, newList)
	d := diff.Diffs[0]
	if d.Type != EndpointChangedDiff {
		t.Fatalf("combined operator+endpoint change Type = %s, want endpoint_changed", d.Type)
	}
	// Both the operator and both endpoint changes are retained with source.
	opChange := findChange(d.Changes, "operator")
	if opChange == nil || opChange.OldValue != "OpA" || opChange.NewValue != "OpB" ||
		opChange.OldSource != "OpA" || opChange.NewSource != "OpB" {
		t.Errorf("operator provenance not preserved: %+v", opChange)
	}
	urlChange := findChange(d.Changes, "url")
	if urlChange == nil || urlChange.OldValue != "https://old.example" || urlChange.NewValue != "https://new.example" {
		t.Errorf("url change not preserved: %+v", urlChange)
	}
	dnsChange := findChange(d.Changes, "dns")
	if dnsChange == nil || dnsChange.OldValue != "old.dns.example" || dnsChange.NewValue != "new.dns.example" {
		t.Errorf("dns change not preserved: %+v", dnsChange)
	}
	// The operator history carried by the new entry remains accessible and the
	// cryptographic identity was untouched.
	if len(d.New.PreviousOperators()) != 1 || d.New.PreviousOperators()[0].Name != "OpA" {
		t.Errorf("previous operator history not reachable through record")
	}
	if string(d.Old.Key()) != string(d.New.Key()) {
		t.Errorf("identity changed despite same key: %q vs %q", d.Old.Key(), d.New.Key())
	}
}

func TestFlattenCoversBothKinds(t *testing.T) {
	ll := listWithLogs(opWithLogs("OpA",
		[]*Log{rfcLog("OpA", "L", "k1", "https://l.example/", nil)},
		[]*TiledLog{tiledLog("OpA", "T", "k2", "https://s.example/", "https://m.example/", nil)}))
	records := flatten(ll)
	if len(records) != 2 {
		t.Fatalf("flatten = %d records, want 2", len(records))
	}
	kinds := map[LogKind]bool{}
	for _, r := range records {
		kinds[r.Kind] = true
		if r.OperatorName != "OpA" {
			t.Errorf("operator name not propagated: %+v", r)
		}
	}
	if !kinds[RFC6962Log] || !kinds[TiledLogKind] {
		t.Errorf("flatten missed a log kind: %+v", kinds)
	}
	// Endpoint accessors return the right fields per kind.
	tile := records[1]
	if !reflect.DeepEqual(tile.Endpoints(), []string{"https://s.example/", "https://m.example/"}) {
		t.Errorf("tiled endpoints = %v", tile.Endpoints())
	}
}
