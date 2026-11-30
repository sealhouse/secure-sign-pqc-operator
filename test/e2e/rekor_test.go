//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	tlog "github.com/transparency-dev/formats/log"
	tlogproof "github.com/transparency-dev/formats/proof"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/crypto/cryptobyte"
	signednote "golang.org/x/mod/sumdb/note"
	"google.golang.org/protobuf/encoding/protojson"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/controller"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/pki"
)

// TestIdentityLog writes an ML-DSA-44 entry to the identity log and checks
// its inclusion proof and checkpoint against the instance's trusted root,
// the only thing a client trusts.
func TestIdentityLog(t *testing.T) {
	ctx := t.Context()
	cr := &pqcv1alpha1.SecureSignPQC{
		Namespace: namespace, Name: "e2e-log",
		Spec: pqcv1alpha1.SecureSignPQCSpec{
			Version: "2.0",
			Rekor: pqcv1alpha1.RekorSpec{
				Storage: logStorage,
				Ingress: pqcv1alpha1.IngressSpec{Enabled: true, Host: "e2e-log." + namespace + ".example.test"},
			},
		},
	}
	deleteInstance(t, cr)
	if err := k8s.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteInstance(t, cr) })
	if err := waitReady(ctx, cr); err != nil {
		t.Fatalf("instance not Ready: %v; conditions %+v", err, cr.Status.Conditions)
	}
	c := meta.FindStatusCondition(cr.Status.Conditions, pqcv1alpha1.ConditionRekorIngressReady)
	if c == nil || c.Status != metav1.ConditionTrue {
		t.Errorf("RekorIngressReady %+v", c)
	}

	writeVerified(t, ctx, cr)
}

// writeVerified writes an ML-DSA-44 entry to cr's identity log and checks
// its inclusion proof and checkpoint against cr's trusted root, then that
// the log's read path serves a checkpoint covering it.
func writeVerified(t *testing.T, ctx context.Context, cr *pqcv1alpha1.SecureSignPQC) {
	t.Helper()
	shard := controller.RekorShardName(cr.Name, 1)
	var d appsv1.Deployment
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: cr.Namespace, Name: shard}, &d); err != nil {
		t.Fatal(err)
	}
	uid, err := sccUID(ctx, cr.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range runningPods(t, ctx, cr.Namespace, d.Spec.Selector.MatchLabels) {
		assertUID(t, p, uid)
	}

	tl, err := trustedLog(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	logVerifier, origin, err := checkpointVerifier(tl)
	if err != nil {
		t.Fatal(err)
	}
	if len(cr.Status.Rekor.Shards) != 1 || cr.Status.Rekor.Shards[0].Origin != origin {
		t.Errorf("status shards %+v, trusted root origin %s", cr.Status.Rekor.Shards, origin)
	}

	entry, err := newIdentityEntry()
	if err != nil {
		t.Fatal(err)
	}
	body, err := entry.request()
	if err != nil {
		t.Fatal(err)
	}
	res := clientset.CoreV1().RESTClient().Post().
		Namespace(cr.Namespace).Resource("services").Name(fmt.Sprintf("%s:%d", shard, 80)).
		SubResource("proxy").Suffix("api/v2/log/entries").
		SetHeader("Content-Type", "application/json").
		Body(body).Do(ctx)
	raw, err := res.Raw()
	var code int
	res.StatusCode(&code)
	if err != nil || code != 201 {
		logPods(t, ctx, cr.Namespace, d.Spec.Selector.MatchLabels)
		t.Fatalf("write entry: HTTP %d: %v: %s", code, err, raw)
	}

	var pr tlogproof.TLogProof
	if err := pr.Unmarshal(raw); err != nil {
		t.Fatalf("response is not a tlog-proof: %v: %s", err, raw)
	}
	cp, _, _, err := tlog.ParseCheckpoint(pr.Checkpoint, origin, logVerifier)
	if err != nil {
		t.Fatalf("checkpoint does not verify with the trusted root's key: %v", err)
	}
	leaf := rfc6962.DefaultHasher.HashLeaf(entry.leaf())
	hashes := make([][]byte, 0, len(pr.Hashes))
	for _, h := range pr.Hashes {
		hashes = append(hashes, h[:])
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, pr.Index, cp.Size, leaf, hashes, cp.Hash); err != nil {
		t.Fatalf("inclusion proof of entry %d in a tree of %d: %v", pr.Index, cp.Size, err)
	}

	// The read path serves a checkpoint that covers the entry.
	var served []byte
	if err := poll(ctx, 30*time.Second, func() (bool, error) {
		served, err = clientset.CoreV1().RESTClient().Get().
			Namespace(cr.Namespace).Resource("services").Name(fmt.Sprintf("%s:%d", shard, 80)).
			SubResource("proxy").Suffix("checkpoint").DoRaw(ctx)
		if err != nil {
			return false, nil
		}
		latest, _, _, err := tlog.ParseCheckpoint(served, origin, logVerifier)
		if err != nil {
			return false, err
		}
		return latest.Size > pr.Index, nil
	}); err != nil {
		t.Fatalf("served checkpoint %q: %v", served, err)
	}

	// Another key with the same origin does not verify it.
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	foreign := newCosignatureVerifier(origin, other.PublicKey())
	if _, _, _, err := tlog.ParseCheckpoint(pr.Checkpoint, origin, foreign); err == nil {
		t.Error("checkpoint verified with a foreign key")
	}
}

// trustedLog is the only transparency log in cr's trusted root.
func trustedLog(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC) (*prototrustroot.TransparencyLogInstance, error) {
	var cm corev1.ConfigMap
	key := client.ObjectKey{Namespace: cr.Namespace, Name: controller.TrustedRootName(cr.Name)}
	if err := k8s.Get(ctx, key, &cm); err != nil {
		return nil, err
	}
	var tr prototrustroot.TrustedRoot
	if err := protojson.Unmarshal([]byte(cm.Data[controller.TrustedRootKey]), &tr); err != nil {
		return nil, err
	}
	if n := len(tr.GetTlogs()); n != 1 {
		return nil, fmt.Errorf("trusted root lists %d logs, want 1", n)
	}
	return tr.GetTlogs()[0], nil
}

// checkpointVerifier is the signed note verifier a client builds from a
// trusted root log: its key, and its origin from the host of its URL. The
// log ID must be the key hash of both.
func checkpointVerifier(tl *prototrustroot.TransparencyLogInstance) (signednote.Verifier, string, error) {
	u, err := url.Parse(tl.GetBaseUrl())
	if err != nil {
		return nil, "", err
	}
	origin := u.Host
	parsed, err := x509.ParsePKIXPublicKey(tl.GetPublicKey().GetRawBytes())
	if err != nil {
		return nil, "", err
	}
	pub, ok := parsed.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA44() {
		return nil, "", fmt.Errorf("checkpoint key is %T, not ML-DSA-44", parsed)
	}
	if want := pki.LogID(origin, pub); !bytes.Equal(tl.GetLogId().GetKeyId(), want) {
		return nil, "", fmt.Errorf("log ID %x, want the key hash of origin %s and the key, %x",
			tl.GetLogId().GetKeyId(), origin, want)
	}
	return newCosignatureVerifier(origin, pub), origin, nil
}

// cosignatureVerifier verifies a checkpoint signed as c2sp.org/tlog-cosignature
// defines for ML-DSA-44: an 8-byte timestamp, then the signature of the
// subtree/v1 message for the whole tree at that time.
type cosignatureVerifier struct {
	origin  string
	pub     *mldsa.PublicKey
	keyHash uint32
}

// newCosignatureVerifier keys pub to origin by the first four bytes of their
// log ID.
func newCosignatureVerifier(origin string, pub *mldsa.PublicKey) cosignatureVerifier {
	return cosignatureVerifier{origin: origin, pub: pub, keyHash: binary.BigEndian.Uint32(pki.LogID(origin, pub))}
}

func (v cosignatureVerifier) Name() string    { return v.origin }
func (v cosignatureVerifier) KeyHash() uint32 { return v.keyHash }

func (v cosignatureVerifier) Verify(msg, sig []byte) bool {
	if len(sig) != 8+mldsa.MLDSA44().SignatureSize() {
		return false
	}
	var cp tlog.Checkpoint
	if rest, err := cp.Unmarshal(msg); err != nil || len(rest) > 0 || len(cp.Hash) != sha256.Size {
		return false
	}
	b := cryptobyte.NewBuilder([]byte("subtree/v1\n\x00"))
	b.AddUint8LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes([]byte(v.origin)) })
	b.AddBytes(sig[:8])
	b.AddUint8LengthPrefixed(func(c *cryptobyte.Builder) { c.AddBytes([]byte(cp.Origin)) })
	b.AddUint64(0)
	b.AddUint64(cp.Size)
	b.AddBytes(cp.Hash)
	signed, err := b.Bytes()
	return err == nil && mldsa.Verify(v.pub, signed, sig[8:], nil) == nil
}

// identitySeparator and contextKey are c2sp.org/identity-transparency's
// signature domain separator and the name of a public key entry's context.
const (
	identitySeparator = "c2sp.org/identity-transparency/v1"
	contextKey        = "context"
)

// identityEntry is a public key credential entry: a message hash and a
// context hash, signed with a new ML-DSA-44 key.
type identityEntry struct {
	pub, sig, message, context []byte
}

func newIdentityEntry() (identityEntry, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return identityEntry{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return identityEntry{}, err
	}
	msg := sha256.Sum256(fmt.Appendf(nil, "e2e %d", time.Now().UnixNano()))
	ctx := sha256.Sum256([]byte("e2e"))
	e := identityEntry{pub: pub, message: msg[:], context: ctx[:]}
	e.sig, err = priv.Sign(nil, append([]byte(identitySeparator+"\x00"), e.hashes()...), nil)
	return e, err
}

// hashes is the signed and logged part of the entry: the message hash
// hashed again, then the context key and value, each hashed twice.
func (e identityEntry) hashes() []byte {
	msg := sha256.Sum256(e.message)
	k := sha256.Sum256([]byte(contextKey))
	kk, vv := sha256.Sum256(k[:]), sha256.Sum256(e.context)
	return slices.Concat(msg[:], kk[:], vv[:])
}

// leaf is the entry as the log stores it: version 1, the hash of the key's
// algorithm and PKIX encoding, the hashes, and the signature's hash.
func (e identityEntry) leaf() []byte {
	root := sha256.Sum256(slices.Concat([]byte("ML-DSA-44"), e.pub))
	sig := sha256.Sum256(e.sig)
	return slices.Concat([]byte{0x01}, root[:], e.hashes(), sig[:])
}

// request is the entry as Rekor's CreateEntry takes it in JSON.
func (e identityEntry) request() ([]byte, error) {
	return json.Marshal(map[string]any{
		"publicKey": map[string][]byte{"publicKey": e.pub, "signature": e.sig, "context": e.context},
		"message":   e.message,
	})
}
