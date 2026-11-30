// Copyright 2016 Google LLC. All Rights Reserved.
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

package x509util_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/google/certificate-transparency-go/x509"
	"github.com/google/certificate-transparency-go/x509/pkix"
	"github.com/google/certificate-transparency-go/x509util"
)

func TestLoadSingleCertFromPEMs(t *testing.T) {
	for _, p := range []string{pemCACert, pemCACertWithOtherStuff, pemCACertDuplicated} {
		pool := x509util.NewPEMCertPool()

		ok := pool.AppendCertsFromPEM([]byte(p))
		if !ok {
			t.Fatal("Expected to append a certificate ok")
		}
		if got, want := len(pool.Subjects()), 1; got != want {
			t.Fatalf("Got %d cert(s) in the pool, expected %d", got, want)
		}
	}
}

func TestBadOrEmptyCertificateRejected(t *testing.T) {
	for _, p := range []string{pemUnknownBlockType, pemCACertBad} {
		pool := x509util.NewPEMCertPool()

		ok := pool.AppendCertsFromPEM([]byte(p))
		if ok {
			t.Fatal("Expected appending no certs")
		}
		if got, want := len(pool.Subjects()), 0; got != want {
			t.Fatalf("Got %d cert(s) in pool, expected %d", got, want)
		}
	}
}

func TestLoadMultipleCertsFromPEM(t *testing.T) {
	pool := x509util.NewPEMCertPool()

	ok := pool.AppendCertsFromPEM([]byte(pemCACertMultiple))
	if !ok {
		t.Fatal("Rejected valid multiple certs")
	}
	if got, want := len(pool.Subjects()), 2; got != want {
		t.Fatalf("Got %d certs in pool, expected %d", got, want)
	}
}

func TestRejectedFingerprints(t *testing.T) {
	cert := parsePEM(t, pemCACert)
	spkiFP := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	for _, tc := range []struct {
		name      string
		rejected  []string
		wantCount int
		wantErr   bool
	}{
		{
			name:      "reject-by-spki-fingerprint",
			rejected:  []string{hex.EncodeToString(spkiFP[:])},
			wantCount: 0,
		},
		{
			name:      "allow-non-matching",
			rejected:  []string{"0000000000000000000000000000000000000000000000000000000000000000"},
			wantCount: 1,
		},
		{
			name:     "invalid-hex",
			rejected: []string{"invalid-hex"},
			wantErr:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, err := x509util.NewPEMCertPoolWithRejectedFingerprints(tc.rejected)
			if tc.wantErr {
				if err == nil {
					t.Fatal("NewPEMCertPoolWithRejectedFingerprints() = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("NewPEMCertPoolWithRejectedFingerprints() = %v", err)
			}
			pool.AddCert(cert)
			if got := len(pool.Subjects()); got != tc.wantCount {
				t.Errorf("len(pool.Subjects()) = %d, want %d", got, tc.wantCount)
			}
		})
	}
}

func TestIncluded(t *testing.T) {
	certs := [2]*x509.Certificate{parsePEM(t, pemCACert), parsePEM(t, pemFakeCACert)}

	// Note: tests are cumulative
	tests := []struct {
		cert *x509.Certificate
		want [2]bool
	}{
		{cert: nil, want: [2]bool{false, false}},
		{cert: nil, want: [2]bool{false, false}},
		{cert: certs[0], want: [2]bool{true, false}},
		{cert: nil, want: [2]bool{true, false}},
		{cert: certs[0], want: [2]bool{true, false}},
		{cert: certs[1], want: [2]bool{true, true}},
		{cert: nil, want: [2]bool{true, true}},
		{cert: certs[1], want: [2]bool{true, true}},
	}

	pool := x509util.NewPEMCertPool()
	for _, test := range tests {
		if test.cert != nil {
			pool.AddCert(test.cert)
		}
		for i, cert := range certs {
			got := pool.Included(cert)
			if got != test.want[i] {
				t.Errorf("pool.Included(cert[%d])=%v, want %v", i, got, test.want[i])
			}
		}
	}
}

func parsePEM(t *testing.T, pemCert string) *x509.Certificate {
	var block *pem.Block
	block, _ = pem.Decode([]byte(pemCert))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
		t.Fatal("No PEM data found")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if x509.IsFatal(err) {
		t.Fatalf("Failed to parse PEM certificate: %v", err)
	}
	return cert
}

func TestAddCertOutcome(t *testing.T) {
	pool := x509util.NewPEMCertPool()
	cert := parsePEM(t, pemCACert)

	if !pool.AddCert(cert) {
		t.Error("AddCert(new cert) = false, want true")
	}
	if pool.AddCert(cert) {
		t.Error("AddCert(same cert again) = true, want false")
	}
	// A fresh parse of the same DER bytes is still the same trust anchor.
	if pool.AddCert(parsePEM(t, pemCACert)) {
		t.Error("AddCert(re-parsed duplicate) = true, want false")
	}

	if got, want := len(pool.RawCertificates()), 1; got != want {
		t.Errorf("len(pool.RawCertificates()) = %d, want %d", got, want)
	}
	if got, want := len(pool.Subjects()), 1; got != want {
		t.Errorf("len(pool.Subjects()) = %d, want %d", got, want)
	}
}

func TestRepeatedImportKeepsSetStable(t *testing.T) {
	pool := x509util.NewPEMCertPool()

	// Importing the same batch repeatedly must not grow or change the set.
	for i := 0; i < 3; i++ {
		if !pool.AppendCertsFromPEM([]byte(pemCACertMultiple)) {
			t.Fatalf("AppendCertsFromPEM() iteration %d = false, want true", i)
		}
		if got, want := len(pool.RawCertificates()), 2; got != want {
			t.Fatalf("iteration %d: len(pool.RawCertificates()) = %d, want %d", i, got, want)
		}
		if got, want := len(pool.Subjects()), 2; got != want {
			t.Fatalf("iteration %d: len(pool.Subjects()) = %d, want %d", i, got, want)
		}
	}

	// A batch mixing already-known and new material imports only the new cert.
	if !pool.AppendCertsFromPEM([]byte(pemCACertMultiple + pemFakeCACert)) {
		t.Fatal("AppendCertsFromPEM(mixed batch) = false, want true")
	}
	if got, want := len(pool.RawCertificates()), 3; got != want {
		t.Fatalf("len(pool.RawCertificates()) = %d, want %d", got, want)
	}
	if got, want := len(pool.Subjects()), 3; got != want {
		t.Fatalf("len(pool.Subjects()) = %d, want %d", got, want)
	}

	// The set usable for filtering (Included / CertPool) and the exported
	// root list (RawCertificates) must describe the same certificates.
	for _, c := range pool.RawCertificates() {
		if !pool.Included(c) {
			t.Errorf("exported root %q is not Included()", c.Subject)
		}
	}
	if !pool.Included(parsePEM(t, pemFakeCACert)) {
		t.Error("pool.Included(pemFakeCACert) = false, want true")
	}
}

func TestRejectedMaterialNotImported(t *testing.T) {
	cert := parsePEM(t, pemCACert)
	spkiFP := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	pool, err := x509util.NewPEMCertPoolWithRejectedFingerprints([]string{hex.EncodeToString(spkiFP[:])})
	if err != nil {
		t.Fatalf("NewPEMCertPoolWithRejectedFingerprints() = %v", err)
	}

	// A batch containing only rejected material is not a successful import
	// and leaves the pool empty.
	if pool.AppendCertsFromPEM([]byte(pemCACert)) {
		t.Error("AppendCertsFromPEM(rejected only) = true, want false")
	}
	if got := len(pool.RawCertificates()); got != 0 {
		t.Errorf("len(pool.RawCertificates()) = %d, want 0", got)
	}

	// In a mixed batch the valid certs are imported and the rejected ones
	// are not; pemCACertMultiple holds pemCACert plus one intermediate.
	if !pool.AppendCertsFromPEM([]byte(pemCACertMultiple)) {
		t.Error("AppendCertsFromPEM(mixed) = false, want true")
	}
	if got, want := len(pool.RawCertificates()), 1; got != want {
		t.Errorf("len(pool.RawCertificates()) = %d, want %d", got, want)
	}
	if pool.Included(cert) {
		t.Error("pool.Included(rejected cert) = true, want false")
	}
	if got, want := len(pool.Subjects()), 1; got != want {
		t.Errorf("len(pool.Subjects()) = %d, want %d", got, want)
	}
}

func TestSameSubjectNameDistinctAnchors(t *testing.T) {
	// Two certificates sharing a Subject name but not a key are distinct
	// trust anchors and must both be retained.
	name := pkix.Name{CommonName: "Same Name CA", Organization: []string{"Test"}}
	makeCert := func(serial int64) *x509.Certificate {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("GenerateKey() = %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               name,
			NotBefore:             time.Now(),
			NotAfter:              time.Now().Add(time.Hour),
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("CreateCertificate() = %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate() = %v", err)
		}
		return cert
	}

	pool := x509util.NewPEMCertPool()
	cert1, cert2 := makeCert(1), makeCert(2)
	if !pool.AddCert(cert1) || !pool.AddCert(cert2) {
		t.Fatal("AddCert() = false for same-name distinct certs, want true for both")
	}
	if got, want := len(pool.RawCertificates()), 2; got != want {
		t.Errorf("len(pool.RawCertificates()) = %d, want %d", got, want)
	}
	if !pool.Included(cert1) || !pool.Included(cert2) {
		t.Error("pool.Included() = false for a same-name cert, want true for both")
	}
}
