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

package audit_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"sync"
	"testing"

	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/audit"
	"github.com/google/certificate-transparency-go/tls"
	"github.com/google/go-cmp/cmp"
)

// signSTH builds an STH for the given tree size/root hash carrying a valid
// signature from priv.
func signSTH(t *testing.T, priv *ecdsa.PrivateKey, treeSize uint64, root ct.SHA256Hash, timestamp uint64) ct.SignedTreeHead {
	t.Helper()
	sth := ct.SignedTreeHead{
		Version:        ct.V1,
		TreeSize:       treeSize,
		Timestamp:      timestamp,
		SHA256RootHash: root,
	}
	signed, err := ct.SerializeSTHSignatureInput(sth)
	if err != nil {
		t.Fatalf("SerializeSTHSignatureInput: %v", err)
	}
	ds, err := tls.CreateSignature(*priv, tls.SHA256, signed)
	if err != nil {
		t.Fatalf("CreateSignature: %v", err)
	}
	sth.TreeHeadSignature = ct.DigitallySigned(ds)
	return sth
}

func rootHash(b byte) ct.SHA256Hash {
	var h ct.SHA256Hash
	for i := range h {
		h[i] = b
	}
	return h
}

func newTestObserver(t *testing.T) (*audit.STHObserver, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	verifier, err := ct.NewSignatureVerifier(&priv.PublicKey)
	if err != nil {
		t.Fatalf("NewSignatureVerifier: %v", err)
	}
	obs, err := audit.NewSTHObserver(verifier)
	if err != nil {
		t.Fatalf("NewSTHObserver: %v", err)
	}
	return obs, priv
}

func TestNewSTHObserverRequiresVerifier(t *testing.T) {
	if _, err := audit.NewSTHObserver(nil); err == nil {
		t.Fatal("NewSTHObserver(nil) = _, nil; want error")
	}
}

func TestObserveStatusTransitions(t *testing.T) {
	obs, priv := newTestObserver(t)

	rootA := rootHash(0x01)
	rootB := rootHash(0x02)

	tests := []struct {
		name      string
		sth       ct.SignedTreeHead
		want      audit.Status
		wantConfl bool
	}{
		{
			name:      "first observation",
			sth:       signSTH(t, priv, 10, rootA, 1000),
			want:      audit.StatusNew,
			wantConfl: false,
		},
		{
			name:      "normal growth",
			sth:       signSTH(t, priv, 20, rootB, 2000),
			want:      audit.StatusGrew,
			wantConfl: false,
		},
		{
			name:      "earlier observation",
			sth:       signSTH(t, priv, 10, rootA, 1000),
			want:      audit.StatusEarlier,
			wantConfl: false,
		},
		{
			name:      "equal commitment",
			sth:       signSTH(t, priv, 20, rootB, 2000),
			want:      audit.StatusEqual,
			wantConfl: false,
		},
		{
			name:      "conflict at same size",
			sth:       signSTH(t, priv, 20, rootA, 3000),
			want:      audit.StatusConflict,
			wantConfl: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, confl, err := obs.Observe(test.sth)
			if err != nil {
				t.Fatalf("Observe: %v", err)
			}
			if got != test.want {
				t.Errorf("Observe status = %v, want %v", got, test.want)
			}
			if (confl != nil) != test.wantConfl {
				t.Errorf("Observe conflict = %v, want present=%v", confl, test.wantConfl)
			}
		})
	}
}

func TestLatestTracksForwardGrowthOnly(t *testing.T) {
	obs, priv := newTestObserver(t)

	if got := obs.Latest(); got != nil {
		t.Errorf("Latest before any observation = %v, want nil", got)
	}

	sth10 := signSTH(t, priv, 10, rootHash(0x10), 1000)
	if _, _, err := obs.Observe(sth10); err != nil {
		t.Fatal(err)
	}
	sth20 := signSTH(t, priv, 20, rootHash(0x20), 2000)
	if _, _, err := obs.Observe(sth20); err != nil {
		t.Fatal(err)
	}

	// An earlier observation must not move the latest state backwards.
	earlier := signSTH(t, priv, 5, rootHash(0x05), 500)
	if status, _, err := obs.Observe(earlier); err != nil || status != audit.StatusEarlier {
		t.Fatalf("earlier Observe = %v, %v; want StatusEarlier, nil", status, err)
	}
	if got := obs.Latest(); !cmp.Equal(*got, sth20) {
		t.Errorf("Latest after earlier observation = %v, want %v", got, sth20)
	}

	// A conflicting observation must not move the latest state either.
	fork := signSTH(t, priv, 20, rootHash(0x99), 3000)
	if status, _, err := obs.Observe(fork); err != nil || status != audit.StatusConflict {
		t.Fatalf("conflicting Observe = %v, %v; want StatusConflict, nil", status, err)
	}
	if got := obs.Latest(); !cmp.Equal(*got, sth20) {
		t.Errorf("Latest after conflict = %v, want %v", got, sth20)
	}

	// A later, larger authenticated STH resumes normal growth.
	sth30 := signSTH(t, priv, 30, rootHash(0x30), 4000)
	if status, _, err := obs.Observe(sth30); err != nil || status != audit.StatusGrew {
		t.Fatalf("growth Observe = %v, %v; want StatusGrew, nil", status, err)
	}
	if got := obs.Latest(); !cmp.Equal(*got, sth30) {
		t.Errorf("Latest after growth = %v, want %v", got, sth30)
	}
}

func TestConflictEvidenceIsCompleteAndStable(t *testing.T) {
	obs, priv := newTestObserver(t)

	rootA := rootHash(0xAA)
	rootC := rootHash(0xCC)

	original := signSTH(t, priv, 42, rootA, 1000)
	if _, _, err := obs.Observe(original); err != nil {
		t.Fatal(err)
	}
	fork := signSTH(t, priv, 42, rootC, 2000)
	status, evidence, err := obs.Observe(fork)
	if err != nil {
		t.Fatal(err)
	}
	if status != audit.StatusConflict {
		t.Fatalf("status = %v, want StatusConflict", status)
	}
	if evidence == nil {
		t.Fatal("Observe returned nil conflict evidence")
	}

	// The evidence is the complete authenticated contradictory pair.
	if !cmp.Equal(evidence.First, original) {
		t.Errorf("evidence.First = %v, want %v", evidence.First, original)
	}
	if !cmp.Equal(evidence.Second, fork) {
		t.Errorf("evidence.Second = %v, want %v", evidence.Second, fork)
	}
	if evidence.First.TreeSize != evidence.Second.TreeSize {
		t.Errorf("evidence tree sizes differ: %d vs %d", evidence.First.TreeSize, evidence.Second.TreeSize)
	}
	if evidence.First.SHA256RootHash == evidence.Second.SHA256RootHash {
		t.Error("evidence root hashes are equal, want different")
	}
	// Both halves must carry signatures that verify against the log key.
	verifier, _ := ct.NewSignatureVerifier(&priv.PublicKey)
	if err := verifier.VerifySTHSignature(evidence.First); err != nil {
		t.Errorf("evidence.First signature does not verify: %v", err)
	}
	if err := verifier.VerifySTHSignature(evidence.Second); err != nil {
		t.Errorf("evidence.Second signature does not verify: %v", err)
	}

	// A second, different conflict must not overwrite the first evidence.
	rootD := rootHash(0xDD)
	secondFork := signSTH(t, priv, 42, rootD, 3000)
	status2, evidence2, err := obs.Observe(secondFork)
	if err != nil || status2 != audit.StatusConflict || evidence2 == nil {
		t.Fatalf("second conflict = %v, %v, %v", status2, evidence2, err)
	}
	if !cmp.Equal(*evidence2, *evidence) {
		t.Error("returned evidence changed after a later conflict; want the first conflict preserved")
	}
	if got := obs.Conflict(); !cmp.Equal(*got, *evidence) {
		t.Error("Conflict() did not return the first retained evidence")
	}
}

func TestConflictPersistsThroughLaterObservations(t *testing.T) {
	obs, priv := newTestObserver(t)

	rootA := rootHash(0x01)
	rootB := rootHash(0x02)

	original := signSTH(t, priv, 10, rootA, 1000)
	if _, _, err := obs.Observe(original); err != nil {
		t.Fatal(err)
	}
	fork := signSTH(t, priv, 10, rootB, 2000)
	if status, _, err := obs.Observe(fork); err != nil || status != audit.StatusConflict {
		t.Fatalf("Observe(fork) = %v, %v", status, err)
	}
	wantEvidence := obs.Conflict()

	// Normal growth after the conflict must not erase the retained evidence.
	grew := signSTH(t, priv, 20, rootHash(0x03), 3000)
	if status, _, err := obs.Observe(grew); err != nil || status != audit.StatusGrew {
		t.Fatalf("Observe(grew) = %v, %v", status, err)
	}
	if got := obs.Conflict(); got == nil || !cmp.Equal(*got, *wantEvidence) {
		t.Errorf("Conflict after growth = %v, want first evidence retained", got)
	}
}

func TestUnauthenticatedSTHDoesNotChangeState(t *testing.T) {
	obs, priv := newTestObserver(t)

	good := signSTH(t, priv, 10, rootHash(0x01), 1000)
	if status, _, err := obs.Observe(good); err != nil || status != audit.StatusNew {
		t.Fatalf("Observe(good) = %v, %v", status, err)
	}

	// An STH signed by a different log key must be rejected.
	otherPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := signSTH(t, otherPriv, 10, rootHash(0x02), 2000)
	if _, _, err := obs.Observe(forged); err == nil {
		t.Error("Observe(forged) = nil error; want signature verification error")
	}

	// A corrupted signature on an otherwise well-formed STH must be rejected.
	corrupt := signSTH(t, priv, 10, rootHash(0x03), 3000)
	if len(corrupt.TreeHeadSignature.Signature) == 0 {
		t.Fatal("test STH has empty signature")
	}
	corrupt.TreeHeadSignature.Signature[0] ^= 0xFF
	if _, _, err := obs.Observe(corrupt); err == nil {
		t.Error("Observe(corrupt) = nil error; want signature verification error")
	}

	// Neither rejected STH changed the trusted state: latest is still the good
	// one, and no conflict was recorded.
	if got := obs.Latest(); !cmp.Equal(*got, good) {
		t.Errorf("Latest after rejected observations = %v, want %v", got, good)
	}
	if got := obs.Conflict(); got != nil {
		t.Errorf("Conflict after rejected observations = %v, want nil", got)
	}
}

func TestCallerMutationDoesNotAffectObserver(t *testing.T) {
	obs, priv := newTestObserver(t)

	sth := signSTH(t, priv, 10, rootHash(0x01), 1000)
	if _, _, err := obs.Observe(sth); err != nil {
		t.Fatal(err)
	}

	// Mutating the caller's input after Observe must not change cached state.
	sth.TreeSize = 999
	sth.SHA256RootHash = rootHash(0x77)
	sth.TreeHeadSignature.Signature[0] ^= 0xFF
	if got := obs.Latest(); got.TreeSize != 10 || got.SHA256RootHash != rootHash(0x01) {
		t.Errorf("cached STH changed after caller mutated input: %v", got)
	}

	// Evidence handed to the caller is independent of the retained copy.
	fork := signSTH(t, priv, 10, rootHash(0x02), 2000)
	_, evidence, err := obs.Observe(fork)
	if err != nil {
		t.Fatal(err)
	}
	retainedBefore := *obs.Conflict()
	evidence.First.TreeSize = 777
	evidence.Second.TreeHeadSignature.Signature[0] ^= 0xFF
	if retained := obs.Conflict(); !cmp.Equal(*retained, retainedBefore) {
		t.Error("retained conflict evidence changed after caller mutated the returned copy")
	}

	// Values returned by the getters are independent copies too.
	latest := obs.Latest()
	latest.TreeSize = 555
	latest.TreeHeadSignature.Signature[0] ^= 0xFF
	if got := obs.Latest(); got.TreeSize != 10 {
		t.Errorf("cached latest changed after caller mutated a getter return: %v", got)
	}
}

func TestStatusString(t *testing.T) {
	tests := map[audit.Status]string{
		audit.StatusNew:      "New",
		audit.StatusGrew:     "Grew",
		audit.StatusEarlier:  "Earlier",
		audit.StatusEqual:    "Equal",
		audit.StatusConflict: "Conflict",
	}
	for status, want := range tests {
		if got := status.String(); got != want {
			t.Errorf("%v.String() = %q, want %q", status, got, want)
		}
	}
	if got := audit.Status(99).String(); got == "" {
		t.Error("unknown status String() is empty")
	}
}

func TestConcurrentObserve(t *testing.T) {
	obs, priv := newTestObserver(t)

	const goroutines = 16
	const perGoroutine = 50

	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				// All goroutines observe growth over the same root series; the
				// observer must serialize these without a data race.
				root := rootHash(byte(i + 1))
				sth := signSTH(t, priv, uint64(i+1), root, uint64(i))
				if _, _, err := obs.Observe(sth); err != nil {
					errs <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent Observe error: %v", err)
	}

	latest := obs.Latest()
	if latest == nil || latest.TreeSize != perGoroutine {
		t.Errorf("Latest after concurrent observations = %v, want tree size %d", latest, perGoroutine)
	}
}

func TestStatusValues(t *testing.T) {
	// Guard against accidental reordering of the documented constants.
	if audit.StatusNew != 0 || audit.StatusGrew != 1 || audit.StatusEarlier != 2 ||
		audit.StatusEqual != 3 || audit.StatusConflict != 4 {
		t.Error("Status constant values changed")
	}
}
