package pki

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/transparency-dev/formats/log"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/mod/sumdb/note"
)

// Checkpoint is a verified checkpoint and the time its signature carries.
type Checkpoint struct {
	log.Checkpoint
	Signed time.Time
}

// checkpointKey signs and verifies a checkpoint as c2sp.org/tlog-cosignature
// defines for ML-DSA-44: the signature, led by its 8-byte timestamp, is of
// the subtree/v1 message for the whole tree at that time.
type checkpointKey struct {
	origin string
	pub    *mldsa.PublicKey
	priv   *mldsa.PrivateKey
	time   uint64
}

func (k checkpointKey) Name() string { return k.origin }

func (k checkpointKey) KeyHash() uint32 {
	return binary.BigEndian.Uint32(LogID(k.origin, k.pub))
}

func (k checkpointKey) Sign(msg []byte) ([]byte, error) {
	m, err := subtreeMessage(k.origin, k.time, msg)
	if err != nil {
		return nil, err
	}
	sig, err := k.priv.Sign(nil, m, nil)
	if err != nil {
		return nil, err
	}
	return append(binary.BigEndian.AppendUint64(nil, k.time), sig...), nil
}

func (k checkpointKey) Verify(msg, sig []byte) bool {
	if len(sig) != 8+mldsa.MLDSA44().SignatureSize() {
		return false
	}
	m, err := subtreeMessage(k.origin, binary.BigEndian.Uint64(sig[:8]), msg)
	return err == nil && mldsa.Verify(k.pub, m, sig[8:], nil) == nil
}

// subtreeMessage is the subtree/v1 message for the checkpoint body msg,
// which may carry no extension lines.
func subtreeMessage(origin string, t uint64, msg []byte) ([]byte, error) {
	var cp log.Checkpoint
	rest, err := cp.Unmarshal(msg)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("checkpoint has extension lines")
	}
	if len(cp.Hash) != sha256.Size {
		return nil, fmt.Errorf("checkpoint hash is %d bytes", len(cp.Hash))
	}
	b := cryptobyte.NewBuilder([]byte("subtree/v1\n\x00"))
	b.AddUint8LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes([]byte(origin)) })
	b.AddUint64(t)
	b.AddUint8LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes([]byte(cp.Origin)) })
	b.AddUint64(0)
	b.AddUint64(cp.Size)
	b.AddBytes(cp.Hash)
	return b.Bytes()
}

// OpenCheckpoint verifies a signed checkpoint with a log's origin and key.
func OpenCheckpoint(signed []byte, origin string, pub *mldsa.PublicKey) (*Checkpoint, error) {
	n, err := note.Open(signed, note.VerifierList(checkpointKey{origin: origin, pub: pub}))
	if err != nil {
		return nil, err
	}
	cp := &Checkpoint{}
	if _, err := cp.Unmarshal([]byte(n.Text)); err != nil {
		return nil, err
	}
	if cp.Origin != origin {
		return nil, fmt.Errorf("checkpoint origin %q, want %q", cp.Origin, origin)
	}
	// The note verified this signature: its key hash, then the timestamp.
	sig, err := base64.StdEncoding.DecodeString(n.Sigs[0].Base64)
	if err != nil {
		return nil, err
	}
	cp.Signed = time.Unix(int64(binary.BigEndian.Uint64(sig[4:12])), 0).UTC()
	return cp, nil
}

// SignCheckpoint signs cp as its log at t, to the second.
func SignCheckpoint(cp log.Checkpoint, priv *mldsa.PrivateKey, t time.Time) ([]byte, error) {
	if t.Unix() < 0 {
		return nil, errors.New("timestamp before 1970")
	}
	return note.Sign(&note.Note{Text: string(cp.Marshal())},
		checkpointKey{origin: cp.Origin, pub: priv.PublicKey(), priv: priv, time: uint64(t.Unix())})
}
