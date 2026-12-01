package pki

import (
	"os"
	"strings"
	"testing"
	"time"
)

const testOrigin = "demo-rekor-1-ns.example.com"

func testCheckpointKey(t *testing.T) []byte {
	t.Helper()
	pem, err := os.ReadFile("testdata/checkpoint-test-key.pem")
	if err != nil {
		t.Fatal(err)
	}
	return pem
}

// A checkpoint rekor-tiles signed opens, and signing it again at a later
// time keeps its tree and carries that time.
func TestCheckpointFromRekorTiles(t *testing.T) {
	k, err := DecodeLogKey(map[string][]byte{KeyPEM: testCheckpointKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := os.ReadFile("testdata/rekor-tiles-checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	cp, err := OpenCheckpoint(signed, testOrigin, k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if cp.Size != 5 || cp.Signed.IsZero() {
		t.Fatalf("checkpoint %+v", cp)
	}
	end := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	final, err := SignCheckpoint(cp.Checkpoint, k, end)
	if err != nil {
		t.Fatal(err)
	}
	again, err := OpenCheckpoint(final, testOrigin, k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if again.Size != cp.Size || string(again.Hash) != string(cp.Hash) || !again.Signed.Equal(end) {
		t.Errorf("re-signed %+v, want size %d signed at %v", again, cp.Size, end)
	}
	if !strings.HasPrefix(string(final), string(cp.Marshal())+"\n— "+testOrigin+" ") {
		t.Errorf("re-signed checkpoint %q has extension lines or another signer", final)
	}

	other, _, err := NewLogKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpoint(signed, testOrigin, other.PublicKey()); err == nil {
		t.Error("checkpoint opened with another log's key")
	}
	if _, err := OpenCheckpoint(signed, "other.example.com", k.PublicKey()); err == nil {
		t.Error("checkpoint opened under another origin")
	}
	tampered := strings.Replace(string(final), "\n5\n", "\n6\n", 1)
	if _, err := OpenCheckpoint([]byte(tampered), testOrigin, k.PublicKey()); err == nil {
		t.Error("a checkpoint with a changed size opened")
	}
}
