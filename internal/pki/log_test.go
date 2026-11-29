package pki

import (
	"encoding/hex"
	"os"
	"testing"
)

// The key hash rekor-server signed a checkpoint with, origin
// demo-rekor-1.ns.svc, under the key in testdata.
const rekorKeyHash = "c2a132df"

func TestLogIDMatchesRekor(t *testing.T) {
	data, err := os.ReadFile("testdata/rekor-checkpoint-pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := DecodeLogPublicKey(data)
	if err != nil {
		t.Fatal(err)
	}
	id := LogID("demo-rekor-1.ns.svc", pub)
	if got := hex.EncodeToString(id[:4]); got != rekorKeyHash {
		t.Errorf("key hash %s, want %s as rekor-server signs it", got, rekorKeyHash)
	}
	if len(id) != 32 {
		t.Errorf("log ID is %d bytes, want the untruncated SHA-256", len(id))
	}
}

func TestLogKeyRoundTrip(t *testing.T) {
	k, data, err := NewLogKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeLogKey(data)
	if err != nil {
		t.Fatal(err)
	}
	if !got.PublicKey().Equal(k.PublicKey()) {
		t.Error("decoded key differs")
	}
	pemPub, err := EncodePublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := DecodeLogPublicKey(pemPub)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(k.PublicKey()) {
		t.Error("decoded public key differs")
	}

	strong, err := generateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	pemKey, err := encodeKey(strong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLogKey(map[string][]byte{KeyPEM: pemKey}); err == nil {
		t.Error("an ML-DSA-65 checkpoint key was accepted")
	}
	strongPub, err := EncodePublicKey(strong.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLogPublicKey(strongPub); err == nil {
		t.Error("an ML-DSA-65 checkpoint public key was accepted")
	}
}
