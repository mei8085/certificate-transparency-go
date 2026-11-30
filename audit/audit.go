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

// Package audit provides primitives for transparency auditors that repeatedly
// observe signed tree heads (STHs) from a CT log.
//
// An [STHObserver] caches the latest authenticated observation of a log and
// retains the full evidence of the first conflicting pair of authenticated
// tree heads it sees.  Two tree heads are in conflict when they are signed by
// the same log, have the same tree size, but commit to different root hashes:
// an append-only Merkle tree can only ever have a single root for a given
// tree size, so such a pair is cryptographic proof that the log has forked.
// Because both tree heads carry valid log signatures, the pair is
// self-authenticating evidence that can be presented to third parties.
package audit

import (
	"errors"
	"fmt"
	"sync"

	ct "github.com/google/certificate-transparency-go"
)

// Status describes how an observed STH relates to the STHs the observer has
// accepted so far.
type Status int

const (
	// StatusNew means the STH is the first authenticated observation of the
	// log.
	StatusNew Status = iota
	// StatusGrew means the STH has a larger tree size than the latest accepted
	// observation and represents normal forward growth of the log.
	StatusGrew
	// StatusEarlier means the STH has a smaller tree size than the latest
	// accepted observation: it is an older view of the log, not a contradiction.
	StatusEarlier
	// StatusEqual means the STH commits to exactly the same tree (the same
	// tree size and root hash) as the latest accepted observation.
	StatusEqual
	// StatusConflict means the STH has the same tree size as the latest
	// accepted observation but commits to a different root hash: it is an
	// authenticated contradictory commitment, i.e. fork evidence.
	StatusConflict
)

// String returns a human-readable representation of the observation status.
func (s Status) String() string {
	switch s {
	case StatusNew:
		return "New"
	case StatusGrew:
		return "Grew"
	case StatusEarlier:
		return "Earlier"
	case StatusEqual:
		return "Equal"
	case StatusConflict:
		return "Conflict"
	default:
		return fmt.Sprintf("Unknown(%d)", int(s))
	}
}

// TreeHeadConflict is the complete, self-authenticating evidence that a log
// signed two contradictory tree heads. First and Second are two validly
// signed STHs with the same tree size but different root hashes. Both carry
// the log's signature over the contradictory commitment, so the pair can be
// presented to any third party to prove misbehaviour without any additional
// trust in the observer.
type TreeHeadConflict struct {
	// First is the tree head that had been accepted as the latest observation
	// when the contradiction was detected.
	First ct.SignedTreeHead
	// Second is the authenticated tree head that contradicts First.
	Second ct.SignedTreeHead
}

func (c TreeHeadConflict) clone() TreeHeadConflict {
	return TreeHeadConflict{
		First:  cloneSTH(c.First),
		Second: cloneSTH(c.Second),
	}
}

// STHObserver observes signed tree heads of a single CT log. It is safe for
// concurrent use.
//
// The observer keeps two pieces of state:
//   - the latest authenticated STH accepted for the log, and
//   - the evidence of the first detected conflict, if any, which is retained
//     for the lifetime of the observer and never overwritten.
//
// Only STHs whose signatures verify against the log's public key can change
// this state; an STH that fails verification is rejected and leaves every
// previously accepted observation and any retained evidence untouched.
type STHObserver struct {
	verifier *ct.SignatureVerifier

	mu       sync.Mutex
	latest   *ct.SignedTreeHead
	conflict *TreeHeadConflict
}

// NewSTHObserver creates an STHObserver that authenticates every observed STH
// with the given signature verifier. An error is returned if verifier is nil,
// as unauthenticated observations cannot be distinguished from forgeries.
func NewSTHObserver(verifier *ct.SignatureVerifier) (*STHObserver, error) {
	if verifier == nil {
		return nil, errors.New("audit: NewSTHObserver requires a non-nil signature verifier")
	}
	return &STHObserver{verifier: verifier}, nil
}

// Observe authenticates and processes an observed STH.
//
// The STH signature is verified first: if it does not verify, the STH is
// rejected, the observer's trusted state is left completely unchanged and a
// non-nil error is returned.
//
// On success the returned Status classifies the observation (first
// observation, normal growth, an earlier view, an equal commitment, or a
// conflict). The returned *TreeHeadConflict is non-nil if and only if the
// status is StatusConflict; it is a copy of the retained evidence for the
// first detected conflict, so later observations never alter evidence that
// has already been handed to a caller.
//
// The passed-in STH is taken by value and defensively copied before being
// retained, so any later mutation of it by the caller cannot affect the
// observer's state or previously returned evidence.
func (o *STHObserver) Observe(sth ct.SignedTreeHead) (Status, *TreeHeadConflict, error) {
	if err := o.verifier.VerifySTHSignature(sth); err != nil {
		return 0, nil, fmt.Errorf("audit: rejecting STH with invalid signature: %w", err)
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	if o.latest == nil {
		first := cloneSTH(sth)
		o.latest = &first
		return StatusNew, nil, nil
	}

	latest := *o.latest
	switch {
	case sth.TreeSize > latest.TreeSize:
		// Normal forward growth of the append-only tree.
		grew := cloneSTH(sth)
		o.latest = &grew
		return StatusGrew, nil, nil
	case sth.TreeSize < latest.TreeSize:
		// An older view of the log: legitimate to observe, but it does not
		// advance the latest known state.
		return StatusEarlier, nil, nil
	}

	// Equal tree sizes. An append-only Merkle tree has exactly one root hash
	// for a given size, so a different authenticated root is a contradiction.
	if sth.SHA256RootHash != latest.SHA256RootHash {
		if o.conflict == nil {
			// Preserve the complete evidence of the first conflict.
			o.conflict = &TreeHeadConflict{
				First:  cloneSTH(latest),
				Second: cloneSTH(sth),
			}
		}
		evidence := o.conflict.clone()
		return StatusConflict, &evidence, nil
	}

	// Same tree size and root hash: the same authenticated commitment,
	// regardless of any difference in the signature bytes or timestamp.
	return StatusEqual, nil, nil
}

// Latest returns a copy of the most recent authenticated STH accepted by the
// observer, or nil if no STH has been accepted yet. The returned copy can be
// freely mutated by the caller without affecting the observer's state.
func (o *STHObserver) Latest() *ct.SignedTreeHead {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.latest == nil {
		return nil
	}
	latest := cloneSTH(*o.latest)
	return &latest
}

// Conflict returns a copy of the evidence of the first detected tree-head
// conflict, or nil if no conflict has been observed. The returned copy can be
// freely mutated by the caller without affecting the retained evidence.
func (o *STHObserver) Conflict() *TreeHeadConflict {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conflict == nil {
		return nil
	}
	conflict := o.conflict.clone()
	return &conflict
}

// cloneSTH returns a deep copy of sth. The only reference-backed field of a
// SignedTreeHead is the signature byte slice, which is copied so that the
// observer never shares mutable storage with a caller-supplied STH.
func cloneSTH(sth ct.SignedTreeHead) ct.SignedTreeHead {
	cp := sth
	cp.TreeHeadSignature.Signature = append([]byte(nil), sth.TreeHeadSignature.Signature...)
	return cp
}
