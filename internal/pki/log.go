package pki

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
)

// PublicKeyPEM is the data key of a transparency log's public checkpoint
// key.
const PublicKeyPEM = "public.pem"

// LogAlgorithm is the parameter set of a transparency log's checkpoint key:
// signed notes define ML-DSA-44 only.
const LogAlgorithm = pqcv1alpha1.MLDSA44

// noteAlgMLDSA44 is ML-DSA-44's signature type in a signed note key hash.
const noteAlgMLDSA44 = 0x06

// NewLogKey returns a new checkpoint key, encoded under KeyPEM.
func NewLogKey() (*mldsa.PrivateKey, map[string][]byte, error) {
	k, err := generateKey(LogAlgorithm)
	if err != nil {
		return nil, nil, err
	}
	pemKey, err := encodeKey(k)
	if err != nil {
		return nil, nil, err
	}
	return k, map[string][]byte{KeyPEM: pemKey}, nil
}

// DecodeLogKey returns the checkpoint key under KeyPEM.
func DecodeLogKey(data map[string][]byte) (*mldsa.PrivateKey, error) {
	k, err := decodeKey(data, KeyPEM)
	if err != nil {
		return nil, err
	}
	if k.PublicKey().Parameters() != mldsa.MLDSA44() {
		return nil, fmt.Errorf("%s: a checkpoint key must be %s", KeyPEM, LogAlgorithm)
	}
	return k, nil
}

// EncodePublicKey is pub as a PEM PUBLIC KEY block.
func EncodePublicKey(pub *mldsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// DecodeLogPublicKey parses a checkpoint public key from its PEM.
func DecodeLogPublicKey(data []byte) (*mldsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("no PUBLIC KEY block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA44() {
		return nil, fmt.Errorf("key is %T, not %s", parsed, LogAlgorithm)
	}
	return pub, nil
}

// LogID is the ID a trusted root lists a log under: the signed note key
// hash of its origin and checkpoint key, untruncated.
func LogID(origin string, pub *mldsa.PublicKey) []byte {
	h := sha256.New()
	h.Write([]byte(origin))
	h.Write([]byte{'\n', noteAlgMLDSA44})
	h.Write(pub.Bytes())
	return h.Sum(nil)
}
