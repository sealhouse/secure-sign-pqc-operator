package pki

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
)

// FulcioIntermediateEKU restricts a Fulcio intermediate to code signing,
// which Fulcio requires of the CA it issues from.
var FulcioIntermediateEKU = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}

// EncodeWithChain returns ca's Secret data with ChainPEM added: the
// intermediate then the root, the chain Fulcio's file CA loads next to
// IntermediateKeyPEM.
func (ca *CA) EncodeWithChain() (map[string][]byte, error) {
	data, err := ca.Encode()
	if err != nil {
		return nil, err
	}
	data[ChainPEM] = encodeCerts(ca.Intermediate, ca.Root)
	return data, nil
}

// CheckFulcioChain checks the ChainPEM of an intermediate Secret against
// ca, its decoded Secret: it must be ca's intermediate then its root, and
// the intermediate must allow code signing, as Fulcio's file CA checks
// before it serves.
func CheckFulcioChain(data map[string][]byte, ca *CA) error {
	certs, err := parseCertificates(data[ChainPEM])
	if err != nil {
		return fmt.Errorf("%s: %w", ChainPEM, err)
	}
	if len(certs) != 2 || !certs[0].Equal(ca.Intermediate) || !certs[1].Equal(ca.Root) {
		return fmt.Errorf("%s must hold %s then %s", ChainPEM, IntermediatePEM, RootPEM)
	}
	if !slices.Contains(ca.Intermediate.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return errors.New("intermediate may not issue code-signing certificates")
	}
	return nil
}
