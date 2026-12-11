//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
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
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/controller"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/pki"
)

// TestIdentityLog writes an ML-DSA-44 entry to the identity log and checks
// its inclusion proof and checkpoint against the instance's trusted root,
// the only thing a client trusts.
func TestIdentityLog(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cr := &pqcv1alpha1.SecureSignPQC{
		Namespace: namespace, Name: "e2e-log",
		Spec: pqcv1alpha1.SecureSignPQCSpec{
			Version: "2.0",
			Rekor:   pqcv1alpha1.RekorSpec{Storage: logStorage, Ingress: rekorIngress(t, ctx, "e2e-log")},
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
	checkRekorIngresses(t, ctx, cr)
	writeVerified(t, ctx, cr)
}

// rekorIngress exposes a test instance's log at hosts under example.test,
// with a certificate for them off OpenShift, where it is required.
func rekorIngress(t *testing.T, ctx context.Context, name string) pqcv1alpha1.RekorIngressSpec {
	t.Helper()
	ing := pqcv1alpha1.RekorIngressSpec{
		Enabled: true, Domain: "example.test",
	}
	if !openshift {
		ing.TLSSecretName = name + "-tls"
		createTLSSecret(t, ctx, ing.TLSSecretName, "*.example.test")
	}
	return ing
}

// createTLSSecret creates a kubernetes.io/tls Secret with a self-signed
// certificate for hosts.
func createTLSSecret(t *testing.T, ctx context.Context, name string, hosts ...string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &corev1.Secret{
		Namespace: namespace, Name: name,
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}
	if err := k8s.Delete(ctx, s); err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	if err := k8s.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k8s.Delete(context.Background(), s) })
}

// checkRekorIngresses checks that the Ingress taking entries routes only
// the write API, to the shard that accepts entries, and that each shard
// serves its reads at its origin, through a Route the router admitted on
// OpenShift.
func checkRekorIngresses(t *testing.T, ctx context.Context, cr *pqcv1alpha1.SecureSignPQC) {
	t.Helper()
	if !meta.IsStatusConditionTrue(cr.Status.Conditions, pqcv1alpha1.ConditionRekorIngressReady) {
		c := meta.FindStatusCondition(cr.Status.Conditions, pqcv1alpha1.ConditionRekorIngressReady)
		t.Errorf("RekorIngressReady %+v", c)
	}
	writeHost := controller.RekorName(cr.Name) + "-" + cr.Namespace + "." + cr.Spec.Rekor.Ingress.Domain
	if got, want := cr.Status.Rekor.ExternalURL, "https://"+writeHost; got != want {
		t.Errorf("status.rekor.externalURL %q, want %s", got, want)
	}
	active, err := activeShard(cr)
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]struct{ host, path, service string }{
		controller.RekorName(cr.Name): {
			writeHost, "/api/v2/log/entries", controller.RekorShardName(cr.Name, active.Shard),
		},
	}
	for _, s := range cr.Status.Rekor.Shards {
		if s.URL != "https://"+s.Origin {
			t.Errorf("shard %d url %s, want its own host %s over TLS", s.Shard, s.URL, s.Origin)
		}
		name := controller.RekorShardName(cr.Name, s.Shard)
		routes[name] = struct{ host, path, service string }{s.Origin, "/", name}
	}
	for name, want := range routes {
		var ing networkingv1.Ingress
		if err := k8s.Get(ctx, client.ObjectKey{Namespace: cr.Namespace, Name: name}, &ing); err != nil {
			t.Fatal(err)
		}
		r := ing.Spec.Rules
		if len(r) != 1 || r[0].Host != want.host || len(r[0].HTTP.Paths) != 1 ||
			r[0].HTTP.Paths[0].Path != want.path || r[0].HTTP.Paths[0].Backend.Service.Name != want.service {
			t.Errorf("Ingress %s rules %+v, want %s%s to %s", name, r, want.host, want.path, want.service)
		}
		if openshift {
			checkRoute(t, ctx, &ing)
		}
	}
}

// writeVerified writes an ML-DSA-44 entry to cr's identity log and checks
// its inclusion proof and checkpoint against cr's trusted root, then that
// the log's read path serves a checkpoint covering it.
func writeVerified(t *testing.T, ctx context.Context, cr *pqcv1alpha1.SecureSignPQC) {
	t.Helper()
	active, err := activeShard(cr)
	if err != nil {
		t.Fatal(err)
	}
	shard := controller.RekorShardName(cr.Name, active.Shard)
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

	tl, err := trustedLog(ctx, cr, active.URL)
	if err != nil {
		t.Fatal(err)
	}
	logVerifier, origin, err := checkpointVerifier(tl)
	if err != nil {
		t.Fatal(err)
	}
	if active.Origin != origin {
		t.Errorf("status shard %+v, trusted root origin %s", active, origin)
	}

	entry, err := newIdentityEntry()
	if err != nil {
		t.Fatal(err)
	}
	body, err := entry.request()
	if err != nil {
		t.Fatal(err)
	}
	raw, code, err := postEntry(ctx, cr.Namespace, shard, body)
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
	if err := servesCheckpoint(ctx, cr.Namespace, shard, origin, logVerifier, pr.Index+1); err != nil {
		t.Fatal(err)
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

// activeShard is the shard in cr's status that accepts entries: the newest
// Active one, whose Service status.rekor.url names.
func activeShard(cr *pqcv1alpha1.SecureSignPQC) (pqcv1alpha1.ShardStatus, error) {
	rs := cr.Status.Rekor
	for _, s := range rs.Shards {
		if s.Stage == pqcv1alpha1.ShardActive {
			if want := "http://" + controller.RekorShardName(cr.Name, s.Shard) + "." + cr.Namespace + ".svc"; rs.URL != want {
				return s, fmt.Errorf("status.rekor.url %s, want shard %d's Service %s", rs.URL, s.Shard, want)
			}
			return s, nil
		}
	}
	return pqcv1alpha1.ShardStatus{}, fmt.Errorf("no active shard in %+v", rs.Shards)
}

// trustedLog is the transparency log at baseURL in cr's trusted root.
func trustedLog(
	ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, baseURL string,
) (*prototrustroot.TransparencyLogInstance, error) {
	var cm corev1.ConfigMap
	key := client.ObjectKey{Namespace: cr.Namespace, Name: controller.TrustedRootName(cr.Name)}
	if err := k8s.Get(ctx, key, &cm); err != nil {
		return nil, err
	}
	var tr prototrustroot.TrustedRoot
	if err := protojson.Unmarshal([]byte(cm.Data[controller.TrustedRootKey]), &tr); err != nil {
		return nil, err
	}
	var found []*prototrustroot.TransparencyLogInstance
	for _, tl := range tr.GetTlogs() {
		if tl.GetBaseUrl() == baseURL {
			found = append(found, tl)
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("trusted root lists %d logs at %s, want 1", len(found), baseURL)
	}
	return found[0], nil
}

// postEntry writes body to a shard's Service and returns the response. An
// error status has its code from the error client-go makes of it.
func postEntry(ctx context.Context, ns, service string, body []byte) ([]byte, int, error) {
	res := clientset.CoreV1().RESTClient().Post().
		Namespace(ns).Resource("services").Name(fmt.Sprintf("%s:%d", service, 80)).
		SubResource("proxy").Suffix("api/v2/log/entries").
		SetHeader("Content-Type", "application/json").
		Body(body).Do(ctx)
	raw, err := res.Raw()
	var code int
	res.StatusCode(&code)
	if status, ok := errors.AsType[*apierrors.StatusError](err); ok && code == 0 {
		code = int(status.Status().Code)
	}
	return raw, code, err
}

// getCheckpoint reads a shard's checkpoint from its Service.
func getCheckpoint(ctx context.Context, ns, service string) ([]byte, error) {
	return clientset.CoreV1().RESTClient().Get().
		Namespace(ns).Resource("services").Name(fmt.Sprintf("%s:%d", service, 80)).
		SubResource("proxy").Suffix("api/v2/checkpoint").DoRaw(ctx)
}

// servesCheckpoint waits for a shard's Service to serve a checkpoint that
// verifies and covers size entries.
func servesCheckpoint(ctx context.Context, ns, service, origin string, v signednote.Verifier, size uint64) error {
	var served []byte
	err := poll(ctx, 30*time.Second, func() (bool, error) {
		var err error
		served, err = getCheckpoint(ctx, ns, service)
		if err != nil {
			return false, nil
		}
		latest, _, _, err := tlog.ParseCheckpoint(served, origin, v)
		if err != nil {
			return false, err
		}
		return latest.Size >= size, nil
	})
	if err != nil {
		return fmt.Errorf("served checkpoint %q: %w", served, err)
	}
	return nil
}

// TestShardRotation raises spec.rekor.shard: the new shard takes entries,
// and the old one refuses them, with its validity in the trusted root
// ending after its last entry, and serves its last checkpoint signed again
// at that end.
func TestShardRotation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cr := &pqcv1alpha1.SecureSignPQC{
		Namespace: namespace, Name: "e2e-rotate",
		Spec: pqcv1alpha1.SecureSignPQCSpec{
			Version: "2.0",
			Rekor:   pqcv1alpha1.RekorSpec{Storage: logStorage, Ingress: rekorIngress(t, ctx, "e2e-rotate")},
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
	writeVerified(t, ctx, cr)
	written := time.Now().Truncate(time.Second)
	first, err := activeShard(cr)
	if err != nil {
		t.Fatal(err)
	}

	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := k8s.Get(ctx, client.ObjectKeyFromObject(cr), cr); err != nil {
			return err
		}
		cr.Spec.Rekor.Shard = 2
		return k8s.Update(ctx, cr)
	}); err != nil {
		t.Fatal(err)
	}
	if err := poll(ctx, 5*time.Minute, func() (bool, error) {
		if err := k8s.Get(ctx, client.ObjectKeyFromObject(cr), cr); err != nil {
			return false, err
		}
		s := cr.Status.Rekor.Shards
		return cr.Status.ObservedGeneration == cr.Generation &&
			meta.IsStatusConditionTrue(cr.Status.Conditions, pqcv1alpha1.ConditionReady) &&
			meta.IsStatusConditionFalse(cr.Status.Conditions, pqcv1alpha1.ConditionRekorShardRotation) &&
			len(s) == 2 && s[0].Stage == pqcv1alpha1.ShardActive && s[1].Stage == pqcv1alpha1.ShardFrozen, nil
	}); err != nil {
		t.Fatalf("rotation to shard 2: %v; shards %+v, conditions %+v", err, cr.Status.Rekor.Shards, cr.Status.Conditions)
	}

	frozen, err := trustedLog(ctx, cr, first.URL)
	if err != nil {
		t.Fatal(err)
	}
	end := frozen.GetPublicKey().GetValidFor().GetEnd()
	if end == nil || end.AsTime().Before(written) {
		t.Errorf("frozen shard ends %v in the trusted root, want at or after its last entry at %v", end, written)
	}
	service := controller.RekorShardName(cr.Name, first.Shard)
	entry, err := newIdentityEntry()
	if err != nil {
		t.Fatal(err)
	}
	body, err := entry.request()
	if err != nil {
		t.Fatal(err)
	}
	if raw, code, err := postEntry(ctx, cr.Namespace, service, body); code != 405 {
		t.Errorf("write to the frozen shard: HTTP %d %s: %v, want 405", code, raw, err)
	}
	v, origin, err := checkpointVerifier(frozen)
	if err != nil {
		t.Fatal(err)
	}
	if err := servesFinalCheckpoint(ctx, cr, first.Shard, origin, v, end.AsTime()); err != nil {
		t.Errorf("frozen shard: %v", err)
	}

	writeVerified(t, ctx, cr)
	if second, _ := activeShard(cr); second.Shard == first.Shard {
		t.Error("the frozen shard still takes entries")
	}
	checkRekorIngresses(t, ctx, cr)
}

// servesFinalCheckpoint waits for a frozen shard to serve the checkpoint
// in its log record, and checks that it verifies, covers the entry written
// to the shard, and is signed at the end of the shard's validity.
func servesFinalCheckpoint(
	ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, shard int32, origin string, v signednote.Verifier, end time.Time,
) error {
	var rec corev1.ConfigMap
	key := client.ObjectKey{Namespace: cr.Namespace, Name: controller.RekorLogName(cr.Name, shard)}
	if err := k8s.Get(ctx, key, &rec); err != nil {
		return err
	}
	final := rec.Data["checkpoint"]
	var served []byte
	// The kubelet updates the record's mount within a minute or so.
	if err := poll(ctx, 3*time.Minute, func() (bool, error) {
		var err error
		served, err = getCheckpoint(ctx, cr.Namespace, controller.RekorShardName(cr.Name, shard))
		return err == nil && string(served) == final, nil
	}); err != nil {
		return fmt.Errorf("serves %q, want the record's final checkpoint %q: %w", served, final, err)
	}
	cp, _, n, err := tlog.ParseCheckpoint(served, origin, v)
	if err != nil {
		return fmt.Errorf("final checkpoint: %w", err)
	}
	if cp.Size < 1 {
		return fmt.Errorf("final checkpoint of %d entries misses the one written", cp.Size)
	}
	sig, err := base64.StdEncoding.DecodeString(n.Sigs[0].Base64)
	if err != nil {
		return err
	}
	if signed := time.Unix(int64(binary.BigEndian.Uint64(sig[4:12])), 0); !signed.Equal(end) {
		return fmt.Errorf("final checkpoint signed %v, want at the shard's end %v", signed, end)
	}
	return nil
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

// identitySeparator and contextKey are c2sp.org/idleaf-tlog's signature
// domain separator and the name of a public key entry's context.
// receiptMLDSA44 is the receipt type for an ML-DSA-44 signature.
const (
	identitySeparator = "c2sp.org/idleaf-tlog"
	contextKey        = "context"
	receiptMLDSA44    = 0x06
)

// identityEntry is a public key credential entry: a message hash and a
// context hash, signed with a new ML-DSA-44 key, its public key raw.
type identityEntry struct {
	pub, sig, message, context []byte
}

func newIdentityEntry() (identityEntry, error) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return identityEntry{}, err
	}
	msg := sha256.Sum256(fmt.Appendf(nil, "e2e %d", time.Now().UnixNano()))
	ctx := sha256.Sum256([]byte("e2e"))
	e := identityEntry{pub: priv.PublicKey().Bytes(), message: msg[:], context: ctx[:]}
	e.sig, err = priv.Sign(nil, append([]byte(identitySeparator+"\x00"), e.prefix()...), nil)
	return e, err
}

// prefix is the signed part of the leaf: version 1, the hash of the receipt
// type and raw public key, the message hash hashed again, then the context
// key and value, each hashed twice.
func (e identityEntry) prefix() []byte {
	owner := sha256.Sum256(append([]byte{receiptMLDSA44}, e.pub...))
	msg := sha256.Sum256(e.message)
	k := sha256.Sum256([]byte(contextKey))
	kk, vv := sha256.Sum256(k[:]), sha256.Sum256(e.context)
	return slices.Concat([]byte{0x01}, owner[:], msg[:], kk[:], vv[:])
}

// leaf is the entry as the log stores it: the prefix and the signature's hash.
func (e identityEntry) leaf() []byte {
	sig := sha256.Sum256(e.sig)
	return slices.Concat(e.prefix(), sig[:])
}

// request is the entry as Rekor's CreateEntry takes it in JSON.
func (e identityEntry) request() ([]byte, error) {
	return json.Marshal(map[string]any{
		"publicKey": map[string]any{"publicKey": e.pub, "algorithm": "ML_DSA_44", "signature": e.sig, "context": e.context},
		"message":   e.message,
	})
}
