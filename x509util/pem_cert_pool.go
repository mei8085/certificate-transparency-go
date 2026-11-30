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

package x509util

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/google/certificate-transparency-go/x509"
	"k8s.io/klog/v2"
)

// String for certificate blocks in BEGIN / END PEM headers
const pemCertificateBlockType string = "CERTIFICATE"

// PEMCertPool is a wrapper / extension to x509.CertPool. It allows us to access the
// raw certs, which we need to serve get-roots request and has stricter handling on loading
// certs into the pool. CertPool ignores errors if at least one cert loads correctly but
// PEMCertPool requires all certs to load.
//
// Certificates are identified by the SHA-256 fingerprint of their raw DER
// encoding, i.e. by their cryptographic identity: two certificates that merely
// share a Subject name are distinct trust anchors and are stored separately,
// while byte-identical certificates are stored only once no matter how many
// times they are imported. All views of the pool (the underlying CertPool used
// for chain validation, and the raw certificate list served to clients) are
// updated atomically, so they always describe the same set of certificates.
type PEMCertPool struct {
	// fingerprints holds the SHA-256 fingerprints of the raw DER of every
	// certificate in the pool, used for dup detection.
	fingerprints map[[sha256.Size]byte]struct{}
	rawCerts     []*x509.Certificate
	certPool     *x509.CertPool
	// rejectedFingerprints holds SHA-256 fingerprints of SubjectPublicKeyInfo
	// values that the pool refuses to accept.
	rejectedFingerprints map[[sha256.Size]byte]struct{}
}

// NewPEMCertPool creates a new, empty, instance of PEMCertPool.
func NewPEMCertPool() *PEMCertPool {
	return &PEMCertPool{
		fingerprints: make(map[[sha256.Size]byte]struct{}),
		certPool:     x509.NewCertPool(),
	}
}

// NewPEMCertPoolWithRejectedFingerprints creates a new, empty, instance of PEMCertPool.
// rejectedFingerprints is a list of hex-encoded SHA-256 SubjectPublicKeyInfo
// fingerprints that should be rejected by the pool.
func NewPEMCertPoolWithRejectedFingerprints(rejectedFingerprints []string) (*PEMCertPool, error) {
	rejected := make(map[[sha256.Size]byte]struct{})
	for _, f := range rejectedFingerprints {
		b, err := hex.DecodeString(f)
		if err != nil {
			return nil, fmt.Errorf("invalid rejected fingerprint %q: %v", f, err)
		}
		if len(b) != sha256.Size {
			return nil, fmt.Errorf("invalid rejected fingerprint length %q: expected %d bytes, got %d", f, sha256.Size, len(b))
		}
		var fingerprint [sha256.Size]byte
		copy(fingerprint[:], b)
		rejected[fingerprint] = struct{}{}
	}
	pool := NewPEMCertPool()
	pool.rejectedFingerprints = rejected
	return pool, nil
}

// AddCert adds a certificate to a pool, unless the certificate is rejected by
// the pool's SubjectPublicKeyInfo rejection policy or a byte-identical
// certificate is already present. Certificates are deduplicated by the SHA-256
// fingerprint of their raw DER encoding, so distinct certificates that happen
// to share a Subject name are all retained. cert must not be nil.
//
// It returns true if the certificate was newly added to the pool, and false if
// it was rejected or already present; in both false cases the pool is left
// unchanged.
func (p *PEMCertPool) AddCert(cert *x509.Certificate) bool {
	if len(p.rejectedFingerprints) > 0 {
		spkiFingerprint := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		if _, exists := p.rejectedFingerprints[spkiFingerprint]; exists {
			klog.Warningf("Rejecting certificate %q with SPKI fingerprint %x", cert.Subject, spkiFingerprint)
			return false
		}
	}
	fingerprint := sha256.Sum256(cert.Raw)
	if _, exists := p.fingerprints[fingerprint]; exists {
		return false
	}

	p.fingerprints[fingerprint] = struct{}{}
	p.certPool.AddCert(cert)
	p.rawCerts = append(p.rawCerts, cert)
	return true
}

// Included indicates whether the given cert is included in the pool.
func (p *PEMCertPool) Included(cert *x509.Certificate) bool {
	fingerprint := sha256.Sum256(cert.Raw)
	_, ok := p.fingerprints[fingerprint]
	return ok
}

// AppendCertsFromPEM adds certs to the pool from a byte slice assumed to contain PEM encoded data.
// Skips over non certificate blocks in the data. Certificates already present in
// the pool are recognized by their raw DER fingerprint and skipped without
// re-parsing, so re-importing an overlapping batch does not repeat parsing or
// storage work. Certificates refused by the pool's rejection policy are not
// added and do not count towards a successful import.
//
// Returns true if at least one certificate in the data is represented in the
// pool (newly added or already present) and no certificate failed to parse.
// Returns false as soon as a certificate fails to parse; certificates imported
// before that point remain in the pool.
func (p *PEMCertPool) AppendCertsFromPEM(pemCerts []byte) (ok bool) {
	for len(pemCerts) > 0 {
		var block *pem.Block
		block, pemCerts = pem.Decode(pemCerts)
		if block == nil {
			break
		}
		if block.Type != pemCertificateBlockType || len(block.Headers) != 0 {
			continue
		}

		// The raw DER encoding is the certificate's cryptographic identity;
		// if it is already in the pool there is nothing to do.
		fingerprint := sha256.Sum256(block.Bytes)
		if _, exists := p.fingerprints[fingerprint]; exists {
			ok = true
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if x509.IsFatal(err) {
			return false
		}

		if p.AddCert(cert) {
			ok = true
		}
	}

	return
}

// AppendCertsFromPEMFile adds certs from a file that contains concatenated PEM data.
func (p *PEMCertPool) AppendCertsFromPEMFile(pemFile string) error {
	pemData, err := os.ReadFile(pemFile)
	if err != nil {
		return fmt.Errorf("failed to load PEM certs file %q: %v", pemFile, err)
	}

	if !p.AppendCertsFromPEM(pemData) {
		return fmt.Errorf("failed to parse PEM certs file %q: no certificate could be added to the pool", pemFile)
	}
	return nil
}

// Subjects returns a list of the DER-encoded subjects of all of the certificates in the pool.
func (p *PEMCertPool) Subjects() (res [][]byte) {
	return p.certPool.Subjects()
}

// CertPool returns the underlying CertPool.
func (p *PEMCertPool) CertPool() *x509.CertPool {
	return p.certPool
}

// RawCertificates returns a list of the raw bytes of certificates that are in this pool
func (p *PEMCertPool) RawCertificates() []*x509.Certificate {
	return p.rawCerts
}
