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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// LogKind distinguishes the two kinds of log carried by a log list.
type LogKind int

const (
	// RFC6962Log is a classic RFC 6962 log, represented by a Log.
	RFC6962Log LogKind = iota
	// TiledLogKind is a Static CT API log, represented by a TiledLog.
	TiledLogKind
)

// String returns a human readable name for the log kind.
func (k LogKind) String() string {
	switch k {
	case RFC6962Log:
		return "rfc6962"
	case TiledLogKind:
		return "tiled"
	default:
		return "unknown"
	}
}

// LogRecord is a flattened view of a single entry in a log list. It keeps
// references back to the original Log or TiledLog so that both versions of the
// original directory remain complete and unmodified; nothing in the diff
// rewrites or removes the source entries.
type LogRecord struct {
	// Kind identifies whether this record is an RFC 6962 log or a tiled log.
	Kind LogKind
	// OperatorName is the name of the operator publishing this entry.
	OperatorName string
	// Log is set when Kind == RFC6962Log, and is nil otherwise.
	Log *Log
	// Tiled is set when Kind == TiledLogKind, and is nil otherwise.
	Tiled *TiledLog
}

// LogID returns the SHA-256 hash of the log's public key. This is the
// cryptographic identity of the log and is therefore the primary key used to
// correlate entries between two versions of a directory.
func (r LogRecord) LogID() []byte {
	if r.Kind == TiledLogKind {
		return r.Tiled.LogID
	}
	return r.Log.LogID
}

// Key returns the DER-encoded public key used to verify SCTs from this log.
func (r LogRecord) Key() []byte {
	if r.Kind == TiledLogKind {
		return r.Tiled.Key
	}
	return r.Log.Key
}

// Description returns the human readable description (the "name") of the log.
func (r LogRecord) Description() string {
	if r.Kind == TiledLogKind {
		return r.Tiled.Description
	}
	return r.Log.Description
}

// Endpoints returns the service endpoint URLs of the log. RFC 6962 logs have a
// single URL; tiled logs have a submission and a monitoring URL.
func (r LogRecord) Endpoints() []string {
	if r.Kind == TiledLogKind {
		return []string{r.Tiled.SubmissionURL, r.Tiled.MonitoringURL}
	}
	return []string{r.Log.URL}
}

// DNS returns the DNS API address of the log, or the empty string if none is
// published.
func (r LogRecord) DNS() string {
	if r.Kind == TiledLogKind {
		return r.Tiled.DNS
	}
	return r.Log.DNS
}

// PreviousOperators returns the operator history attached to the entry.
func (r LogRecord) PreviousOperators() []*PreviousOperator {
	if r.Kind == TiledLogKind {
		return r.Tiled.PreviousOperators
	}
	return r.Log.PreviousOperators
}

// State returns the published state of the entry, from the perspective of the
// log list distributor.
func (r LogRecord) State() *LogStates {
	if r.Kind == TiledLogKind {
		return r.Tiled.State
	}
	return r.Log.State
}

// DiffType classifies the conclusion drawn for a single cryptographic identity
// when comparing two versions of the directory.
type DiffType int

const (
	// UnchangedDiff means the log has the same cryptographic identity (key
	// hash) in both versions and none of its tracked attributes changed.
	UnchangedDiff DiffType = iota
	// RenamedDiff means the same cryptographic identity appears in both
	// versions with a changed description. The key did NOT change, so old SCTs
	// remain verifiable with the same key.
	RenamedDiff
	// KeyRotatedDiff means an entry whose other stable attributes match has a
	// different cryptographic identity: the log genuinely rotated its key. Old
	// SCTs must be verified with the old key, and only the new key is a current
	// submission target.
	KeyRotatedDiff
	// EndpointChangedDiff means the cryptographic identity is unchanged but one
	// or more service endpoints (URLs or DNS) changed.
	EndpointChangedDiff
	// OperatorChangedDiff means the cryptographic identity is unchanged but the
	// publishing operator changed.
	OperatorChangedDiff
	// AddedDiff means the log only exists in the new directory: it is a new
	// cryptographic identity.
	AddedDiff
	// RemovedDiff means the log only exists in the old directory. Its key
	// remains valid as historical evidence for old SCTs, but it is not a current
	// submission target.
	RemovedDiff
	// AmbiguousDiff means the log could not be uniquely correlated between the
	// two versions; every candidate is retained so the ambiguity is explicit.
	AmbiguousDiff
)

// String returns the human readable name of the diff type.
func (d DiffType) String() string {
	switch d {
	case UnchangedDiff:
		return "unchanged"
	case RenamedDiff:
		return "renamed"
	case KeyRotatedDiff:
		return "key_rotated"
	case EndpointChangedDiff:
		return "endpoint_changed"
	case OperatorChangedDiff:
		return "operator_changed"
	case AddedDiff:
		return "added"
	case RemovedDiff:
		return "removed"
	case AmbiguousDiff:
		return "ambiguous"
	default:
		return "unknown"
	}
}

// AttributeChange records a single observed attribute change, preserving both
// the old and new value and where each value came from. It is used to keep the
// provenance of operator and service-endpoint changes.
type AttributeChange struct {
	// Attribute names the changed field, e.g. "description", "operator",
	// "url", "submission_url", "monitoring_url" or "dns".
	Attribute string
	// OldValue is the value in the previous directory version.
	OldValue string
	// OldSource is the operator name under which the old value was published.
	OldSource string
	// NewValue is the value in the current directory version.
	NewValue string
	// NewSource is the operator name under which the new value was published.
	NewSource string
}

// LogDiff is the conclusion for one cryptographic identity (or one
// un-correlatable entry) across two directory versions.
type LogDiff struct {
	// Type is the conclusion of the comparison.
	Type DiffType
	// Kind is the kind of log (RFC 6962 or tiled).
	Kind LogKind
	// Old is the record in the previous directory version, or nil when the
	// identity only exists in the new version.
	Old *LogRecord
	// New is the record in the current directory version, or nil when the
	// identity only exists in the previous version.
	New *LogRecord
	// Changes lists every attribute change observed, including operator and
	// service-endpoint changes, together with their source. It is empty when
	// nothing changed or the entry exists in only one version.
	Changes []AttributeChange
	// AmbiguousCandidates retains every record that could not be uniquely
	// correlated. For an AmbiguousDiff, OldCandidates and NewCandidates hold
	// the competing records from each version; at least one side has more than
	// one candidate.
	OldCandidates []LogRecord
	NewCandidates []LogRecord
	// Note carries a human readable explanation of why the conclusion (in
	// particular an ambiguous or key-rotation conclusion) was reached.
	Note string
}

// LogID returns the cryptographic identity the conclusion is about. For an
// ambiguous diff the candidates' identities may differ, in which case this
// returns nil and the candidates must be inspected directly.
func (d LogDiff) LogID() []byte {
	switch {
	case d.New != nil:
		return d.New.LogID()
	case d.Old != nil:
		return d.Old.LogID()
	case len(d.NewCandidates) > 0:
		return d.NewCandidates[0].LogID()
	case len(d.OldCandidates) > 0:
		return d.OldCandidates[0].LogID()
	default:
		return nil
	}
}

// HistoricalKey is a public key that may be needed to verify an old SCT. It is
// delivered separately from current submission eligibility because a key whose
// log has left the directory is still valid historical evidence.
type HistoricalKey struct {
	// Kind is the kind of log the key belongs to.
	Kind LogKind
	// LogID is the SHA-256 hash of Key.
	LogID []byte
	// Key is the DER-encoded public key.
	Key []byte
	// Description is the description under which the key was last published.
	Description string
	// Source is the operator name under which the key was last published.
	Source string
	// Current is true when the same cryptographic identity is still present in
	// the current directory. It is false for keys that only survive as
	// historical evidence: a key whose log left the directory entirely
	// (Removed) or whose log rotated to a new identity.
	Current bool
	// Removed is true only when the identity has no successor and is absent
	// from the current directory. A rotated-out identity is likewise absent
	// from the current directory but has a successor, so Removed stays false
	// while Current is false.
	Removed bool
}

// LogListDiff is the full result of diffing two versions of a log directory.
// Both source lists are retained verbatim: the diff never mutates them, and the
// records below point into the original entries.
type LogListDiff struct {
	// OldList is the previous directory version, retained complete.
	OldList *LogList
	// NewList is the current directory version, retained complete.
	NewList *LogList
	// Diffs holds one conclusion per cryptographic identity or un-correlatable
	// entry.
	Diffs []LogDiff
}

// flatten produces a single slice containing every log entry in the list,
// remembering its kind and publishing operator.
func flatten(ll *LogList) []LogRecord {
	var records []LogRecord
	for _, op := range ll.Operators {
		for _, l := range op.Logs {
			records = append(records, LogRecord{Kind: RFC6962Log, OperatorName: op.Name, Log: l})
		}
		for _, l := range op.TiledLogs {
			records = append(records, LogRecord{Kind: TiledLogKind, OperatorName: op.Name, Tiled: l})
		}
	}
	return records
}

func normalizeURL(u string) string {
	return strings.TrimRight(u, "/")
}

// stableSignature captures the non-cryptographic attributes that are expected
// to stay the same when a log merely rotates its key.
type stableSignature struct {
	kind     LogKind
	operator string
	urls     string
}

func stableKey(r LogRecord) stableSignature {
	urls := make([]string, 0, 2)
	for _, u := range r.Endpoints() {
		urls = append(urls, normalizeURL(u))
	}
	return stableSignature{kind: r.Kind, operator: r.OperatorName, urls: strings.Join(urls, "|")}
}

// DiffLogLists compares two versions of a log directory and correlates their
// entries by cryptographic identity (the SHA-256 hash of the log's public key).
//
// The correlation rules are:
//   - Entries with the same LogID are the same cryptographic identity. Attribute
//     changes (description, operator, endpoints) are recorded with their source,
//     and a name-only change is reported separately from a real key rotation.
//   - Entries whose LogID appears more than once in a version cannot be
//     correlated uniquely and are reported as ambiguous, retaining all
//     candidates.
//   - Entries left without an identity match are correlated on stable
//     attributes (kind, operator and service endpoints); a match there means a
//     genuine key rotation. Non-unique fallback matches stay ambiguous.
//   - Entries that match nothing are reported as added or removed. A removed
//     key is retained as historical evidence rather than a current target.
//
// Both input lists are kept complete and unmodified.
func DiffLogLists(oldList, newList *LogList) LogListDiff {
	result := LogListDiff{OldList: oldList, NewList: newList}

	oldRecords := flatten(oldList)
	newRecords := flatten(newList)

	// Index every record by cryptographic identity.
	oldByID := make(map[string][]LogRecord)
	newByID := make(map[string][]LogRecord)
	for _, r := range oldRecords {
		oldByID[string(r.LogID())] = append(oldByID[string(r.LogID())], r)
	}
	for _, r := range newRecords {
		newByID[string(r.LogID())] = append(newByID[string(r.LogID())], r)
	}

	matchedOld := make(map[int]bool)
	matchedNew := make(map[int]bool)

	// First pass: correlate on cryptographic identity.
	allIDs := make(map[string]bool)
	for id := range oldByID {
		allIDs[id] = true
	}
	for id := range newByID {
		allIDs[id] = true
	}
	for id := range allIDs {
		olds := oldByID[id]
		news := newByID[id]
		switch {
		case len(olds) == 1 && len(news) == 1:
			result.Diffs = append(result.Diffs, diffMatched(olds[0], news[0]))
			markMatched(matchedOld, oldRecords, olds)
			markMatched(matchedNew, newRecords, news)
		case len(olds) > 0 && len(news) > 0:
			// The identity maps to multiple records on at least one side, so a
			// unique pairing is impossible.
			result.Diffs = append(result.Diffs, ambiguous(olds, news,
				"same cryptographic identity appears in multiple entries, so no unique predecessor/successor can be chosen"))
			markMatched(matchedOld, oldRecords, olds)
			markMatched(matchedNew, newRecords, news)
		case len(olds) > 0:
			// Identity only on the old side; leave it for the fallback stage so
			// that a key rotation at the same endpoints is detected before
			// declaring it removed.
		default:
			// Identity only on the new side; likewise defer for rotation/add.
		}
	}

	// Collect records still awaiting correlation, and index them by stable
	// (non-cryptographic) attributes.
	var unmatchedOld, unmatchedNew []LogRecord
	for i, r := range oldRecords {
		if !matchedOld[i] {
			unmatchedOld = append(unmatchedOld, r)
		}
	}
	for i, r := range newRecords {
		if !matchedNew[i] {
			unmatchedNew = append(unmatchedNew, r)
		}
	}

	oldByStable := make(map[stableSignature][]LogRecord)
	newByStable := make(map[stableSignature][]LogRecord)
	for _, r := range unmatchedOld {
		k := stableKey(r)
		oldByStable[k] = append(oldByStable[k], r)
	}
	for _, r := range unmatchedNew {
		k := stableKey(r)
		newByStable[k] = append(newByStable[k], r)
	}

	usedOld := make(map[int]bool)
	usedNew := make(map[int]bool)

	// Second pass: correlate on stable attributes to detect key rotations.
	for sig, olds := range oldByStable {
		news := newByStable[sig]
		if len(olds) == 0 || len(news) == 0 {
			continue
		}
		if len(olds) == 1 && len(news) == 1 && !bytes.Equal(olds[0].LogID(), news[0].LogID()) {
			result.Diffs = append(result.Diffs, diffKeyRotation(olds[0], news[0]))
			usedOld[indexOf(unmatchedOld, olds[0])] = true
			usedNew[indexOf(unmatchedNew, news[0])] = true
			continue
		}
		// Multiple candidates on at least one side: keep the ambiguity.
		result.Diffs = append(result.Diffs, ambiguous(olds, news,
			"stable attributes match multiple entries with different cryptographic identities, so the key-rotation relationship is not unique"))
		for _, r := range olds {
			usedOld[indexOf(unmatchedOld, r)] = true
		}
		for _, r := range news {
			usedNew[indexOf(unmatchedNew, r)] = true
		}
	}

	// Anything still unmatched has left or joined the directory.
	for i, r := range unmatchedOld {
		if usedOld[i] {
			continue
		}
		result.Diffs = append(result.Diffs, LogDiff{
			Type: RemovedDiff,
			Kind: r.Kind,
			Old:  recordPtr(r),
			Note: "key remains valid for verifying historical SCTs but the log is no longer a current submission target",
		})
	}
	for i, r := range unmatchedNew {
		if usedNew[i] {
			continue
		}
		result.Diffs = append(result.Diffs, LogDiff{
			Type: AddedDiff,
			Kind: r.Kind,
			New:  recordPtr(r),
			Note: "new cryptographic identity with no predecessor in the previous directory version",
		})
	}

	return result
}

// markMatched records that every entry in group has already been correlated,
// using pointer identity so duplicated-valued entries are handled separately.
func markMatched(matched map[int]bool, all []LogRecord, group []LogRecord) {
	for _, g := range group {
		for i, r := range all {
			if sameRecord(r, g) {
				matched[i] = true
				break
			}
		}
	}
}

// indexOf returns the position of target in records, comparing pointers so that
// duplicate-valued records are still distinguished.
func indexOf(records []LogRecord, target LogRecord) int {
	for i, r := range records {
		if sameRecord(r, target) {
			return i
		}
	}
	return -1
}

func sameRecord(a, b LogRecord) bool {
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == TiledLogKind {
		return a.Tiled == b.Tiled
	}
	return a.Log == b.Log
}

func recordPtr(r LogRecord) *LogRecord {
	return &r
}

// diffMatched compares two records sharing a cryptographic identity and decides
// whether the identity is unchanged or only its non-key attributes moved.
func diffMatched(old, new LogRecord) LogDiff {
	d := LogDiff{Kind: old.Kind, Old: recordPtr(old), New: recordPtr(new)}
	d.Changes = compareAttributes(old, new)

	hasRename := false
	hasEndpoint := false
	hasOperator := false
	for _, c := range d.Changes {
		switch c.Attribute {
		case "description":
			hasRename = true
		case "operator":
			hasOperator = true
		case "url", "submission_url", "monitoring_url", "dns":
			hasEndpoint = true
		}
	}
	switch {
	case hasRename:
		d.Type = RenamedDiff
		d.Note = "same cryptographic identity with a changed description; the key did not change"
	case hasEndpoint && hasOperator:
		d.Type = EndpointChangedDiff
		d.Note = "same cryptographic identity with new service endpoints and a new operator"
	case hasEndpoint:
		d.Type = EndpointChangedDiff
		d.Note = "same cryptographic identity with new service endpoints"
	case hasOperator:
		d.Type = OperatorChangedDiff
		d.Note = "same cryptographic identity with a new operator"
	default:
		d.Type = UnchangedDiff
	}
	return d
}

// diffKeyRotation handles records matched on stable attributes whose
// cryptographic identities differ: this is a genuine key change rather than a
// rename.
func diffKeyRotation(old, new LogRecord) LogDiff {
	d := LogDiff{
		Type: KeyRotatedDiff,
		Kind: old.Kind,
		Old:  recordPtr(old),
		New:  recordPtr(new),
		Note: "same operator and service endpoints but a different cryptographic identity; the log genuinely rotated its key",
	}
	d.Changes = append(d.Changes, AttributeChange{
		Attribute: "log_id",
		OldValue:  hexID(old.LogID()),
		OldSource: old.OperatorName,
		NewValue:  hexID(new.LogID()),
		NewSource: new.OperatorName,
	})
	// Attribute drift (e.g. a rename at rotation time) is still worth keeping.
	for _, c := range compareAttributes(old, new) {
		if c.Attribute != "log_id" {
			d.Changes = append(d.Changes, c)
		}
	}
	return d
}

func ambiguous(olds, news []LogRecord, note string) LogDiff {
	d := LogDiff{Type: AmbiguousDiff, Note: note}
	d.OldCandidates = append(d.OldCandidates, olds...)
	d.NewCandidates = append(d.NewCandidates, news...)
	if len(olds) > 0 {
		d.Kind = olds[0].Kind
	} else if len(news) > 0 {
		d.Kind = news[0].Kind
	}
	return d
}

// compareAttributes returns the provenance-preserving list of attribute
// differences between two records. It covers the description (name), operator
// and every service endpoint, and always records the operator each value was
// published under.
func compareAttributes(old, new LogRecord) []AttributeChange {
	var changes []AttributeChange

	if old.Description() != new.Description() {
		changes = append(changes, AttributeChange{
			Attribute: "description",
			OldValue:  old.Description(), OldSource: old.OperatorName,
			NewValue: new.Description(), NewSource: new.OperatorName,
		})
	}
	if old.OperatorName != new.OperatorName {
		changes = append(changes, AttributeChange{
			Attribute: "operator",
			OldValue:  old.OperatorName, OldSource: old.OperatorName,
			NewValue: new.OperatorName, NewSource: new.OperatorName,
		})
	}

	oldEndpoints := endpointFields(old)
	newEndpoints := endpointFields(new)
	for attr, oldVal := range oldEndpoints {
		newVal := newEndpoints[attr]
		if oldVal != newVal {
			changes = append(changes, AttributeChange{
				Attribute: attr,
				OldValue:  oldVal, OldSource: old.OperatorName,
				NewValue: newVal, NewSource: new.OperatorName,
			})
		}
	}
	if old.DNS() != new.DNS() {
		changes = append(changes, AttributeChange{
			Attribute: "dns",
			OldValue:  old.DNS(), OldSource: old.OperatorName,
			NewValue: new.DNS(), NewSource: new.OperatorName,
		})
	}
	return changes
}

// endpointFields returns the named endpoint fields of a record, using
// normalized URLs so trailing-slash differences are not reported as changes.
func endpointFields(r LogRecord) map[string]string {
	if r.Kind == TiledLogKind {
		return map[string]string{
			"submission_url": normalizeURL(r.Tiled.SubmissionURL),
			"monitoring_url": normalizeURL(r.Tiled.MonitoringURL),
		}
	}
	return map[string]string{
		"url": normalizeURL(r.Log.URL),
	}
}

func hexID(id []byte) string {
	return strings.ToUpper(hex.EncodeToString(id))
}

// HistoricalVerificationKeys returns every public key an auditor may need to
// verify old SCTs. Keys whose logs left the current directory are included with
// Removed set and Current false: they stay valid as historical evidence but are
// not current submission targets. Keys of ambiguous entries are all retained so
// that no unverifiable historical SCT results from an unresolvable correlation.
//
// Duplicate cryptographic identities are returned only once.
func (d LogListDiff) HistoricalVerificationKeys() []HistoricalKey {
	seen := make(map[string]bool)
	var keys []HistoricalKey

	add := func(r LogRecord, current, removed bool) {
		id := string(r.LogID())
		if seen[id] {
			return
		}
		seen[id] = true
		keys = append(keys, HistoricalKey{
			Kind:        r.Kind,
			LogID:       r.LogID(),
			Key:         r.Key(),
			Description: r.Description(),
			Source:      r.OperatorName,
			Current:     current,
			Removed:     removed,
		})
	}

	for _, diff := range d.Diffs {
		switch diff.Type {
		case AddedDiff:
			add(*diff.New, true, false)
		case RemovedDiff:
			add(*diff.Old, false, true)
		case KeyRotatedDiff:
			// The old identity has no entry in the current directory: its key is
			// retained purely for verifying SCTs issued before the rotation.
			add(*diff.Old, false, false)
			add(*diff.New, true, false)
		case AmbiguousDiff:
			// Retain every candidate key; ambiguity must not silently drop a
			// key needed to verify an old SCT. Old candidates cannot be claimed
			// as current identities, new candidates are present in the new list.
			for _, r := range diff.OldCandidates {
				add(r, false, false)
			}
			for _, r := range diff.NewCandidates {
				add(r, true, false)
			}
		default:
			if diff.Old != nil {
				add(*diff.Old, true, false)
			}
			if diff.New != nil {
				add(*diff.New, true, false)
			}
		}
	}
	return keys
}

// CurrentSubmissionTargets returns the cryptographic identities that are
// present in the current directory version and therefore qualify as current
// delivery targets. Removed logs are deliberately excluded: their keys remain
// available through HistoricalVerificationKeys for SCT verification only.
//
// Because eligibility also depends on each log's published state, callers can
// further filter on Status, e.g. to keep only Usable logs.
func (d LogListDiff) CurrentSubmissionTargets() []LogRecord {
	seen := make(map[string]bool)
	var targets []LogRecord
	add := func(r LogRecord) {
		id := string(r.LogID())
		if seen[id] {
			return
		}
		seen[id] = true
		targets = append(targets, r)
	}
	for _, diff := range d.Diffs {
		if diff.Type == RemovedDiff {
			continue
		}
		if diff.New != nil {
			add(*diff.New)
		}
		for _, r := range diff.NewCandidates {
			add(r)
		}
	}
	return targets
}

// CurrentSubmissionTargetsByStatus narrows CurrentSubmissionTargets to the logs
// whose current published state is one of the supplied statuses, e.g. pass
// []LogStatus{UsableLogStatus} for logs that may currently receive submissions.
func (d LogListDiff) CurrentSubmissionTargetsByStatus(statuses []LogStatus) []LogRecord {
	wanted := make(map[LogStatus]bool)
	for _, s := range statuses {
		wanted[s] = true
	}
	var eligible []LogRecord
	for _, r := range d.CurrentSubmissionTargets() {
		if wanted[r.State().LogStatus()] {
			eligible = append(eligible, r)
		}
	}
	return eligible
}

// DiffByType returns the subset of conclusions of the given type.
func (d LogListDiff) DiffByType(t DiffType) []LogDiff {
	var out []LogDiff
	for _, diff := range d.Diffs {
		if diff.Type == t {
			out = append(out, diff)
		}
	}
	return out
}

// FindDiffByKeyHash returns the conclusion for a given cryptographic identity,
// or nil if it does not participate in the diff. Ambiguous conclusions whose
// candidates do not share an identity are not returned here; inspect Diffs
// directly for those.
func (d LogListDiff) FindDiffByKeyHash(keyhash [sha256.Size]byte) *LogDiff {
	for i := range d.Diffs {
		if bytes.Equal(d.Diffs[i].LogID(), keyhash[:]) {
			return &d.Diffs[i]
		}
	}
	return nil
}
