package pki

import (
	"crypto/x509"
	"maps"
	"strings"
	"testing"
	"time"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
)

func fulcioCA(t *testing.T, eku []x509.ExtKeyUsage) *CA {
	t.Helper()
	root, err := NewRoot(pqcv1alpha1.MLDSA65, "test root", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := root.IssueIntermediate(pqcv1alpha1.MLDSA65, "test intermediate", eku, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// The Secret must pass the checks Fulcio's file CA makes before it serves:
// the chain's first certificate verifies to its last for code signing, is
// a CA, and is the key's.
func TestFulcioSecretMeetsFileCAChecks(t *testing.T) {
	ca := fulcioCA(t, FulcioIntermediateEKU)
	data, err := ca.EncodeWithChain()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeCA(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckFulcioChain(data, decoded); err != nil {
		t.Fatal(err)
	}
	certs, err := parseCertificates(data[ChainPEM])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certs[len(certs)-1])
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err != nil {
		t.Fatalf("chain does not verify for code signing: %v", err)
	}
	key, err := decodeKey(data, IntermediateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !certs[0].IsCA || !key.PublicKey().Equal(certs[0].PublicKey) {
		t.Fatal("first certificate is not the key's CA certificate")
	}
}

func TestCheckFulcioChainRejects(t *testing.T) {
	ca := fulcioCA(t, FulcioIntermediateEKU)
	good, err := ca.EncodeWithChain()
	if err != nil {
		t.Fatal(err)
	}
	other := fulcioCA(t, FulcioIntermediateEKU)
	tsa := fulcioCA(t, TSAIntermediateEKU)
	tsaData, err := tsa.EncodeWithChain()
	if err != nil {
		t.Fatal(err)
	}
	with := func(v []byte) map[string][]byte {
		d := maps.Clone(good)
		d[ChainPEM] = v
		return d
	}
	for name, tc := range map[string]struct {
		data map[string][]byte
		ca   *CA
		says string
	}{
		"no chain":        {with(nil), ca, "no certificates"},
		"root first":      {with(encodeCerts(ca.Root, ca.Intermediate)), ca, "must hold"},
		"intermediate":    {with(encodeCerts(ca.Intermediate)), ca, "must hold"},
		"another CA":      {with(encodeCerts(other.Intermediate, other.Root)), ca, "must hold"},
		"timestamping CA": {tsaData, tsa, "code-signing"},
	} {
		if err := CheckFulcioChain(tc.data, tc.ca); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: got %v, want an error saying %q", name, err, tc.says)
		}
	}
}
