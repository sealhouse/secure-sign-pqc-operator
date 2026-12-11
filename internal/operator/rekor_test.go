package operator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	tlog "github.com/transparency-dev/formats/log"
	"google.golang.org/protobuf/encoding/protojson"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/controller"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/pki"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/versions"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/versions/supported"
)

var shardDeployment = controller.RekorShardName("demo", 1)

// publishedLog returns the trusted root's only transparency log.
func publishedLog(ctx context.Context, ns string) (*prototrustroot.TransparencyLogInstance, error) {
	logs, err := publishedLogs(ctx, ns)
	if err != nil {
		return nil, err
	}
	if n := len(logs); n != 1 {
		return nil, fmt.Errorf("trusted root lists %d logs, want 1", n)
	}
	return logs[0], nil
}

// publishedLogs returns the trusted root's transparency logs, oldest first.
func publishedLogs(ctx context.Context, ns string) ([]*prototrustroot.TransparencyLogInstance, error) {
	var cm corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.TrustedRootName("demo")}, &cm); err != nil {
		return nil, err
	}
	var tr prototrustroot.TrustedRoot
	if err := protojson.Unmarshal([]byte(cm.Data[controller.TrustedRootKey]), &tr); err != nil {
		return nil, err
	}
	return tr.GetTlogs(), nil
}

func TestRekorDefaultsAndValidation(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	ns := createNamespace(t, "rekor-crd")

	cr := newLogInstance(ns)
	if err := k8s.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if !ptr.Deref(cr.Spec.Rekor.Enabled, false) {
		t.Error("spec.rekor.enabled does not default to true")
	}
	if s := cr.Spec.Rekor.Storage.Size; s == nil || s.Cmp(resource.MustParse("5Gi")) != 0 {
		t.Errorf("default storage size %v, want 5Gi", s)
	}
	for name, edit := range map[string]func(*pqcv1alpha1.SecureSignPQC){
		"disable":              func(c *pqcv1alpha1.SecureSignPQC) { c.Spec.Rekor.Enabled = new(false) },
		"set storageClassName": func(c *pqcv1alpha1.SecureSignPQC) { c.Spec.Rekor.Storage.StorageClassName = "fast" },
	} {
		c := getCR(t, ns)
		edit(c)
		if err := k8s.Update(ctx, c); !apierrors.IsInvalid(err) {
			t.Errorf("%s: got %v, want Invalid", name, err)
		}
	}
	if getCR(t, ns).Spec.Rekor.Shard != 1 {
		t.Error("spec.rekor.shard does not default to 1")
	}
	c := getCR(t, ns)
	c.Spec.Rekor.Shard = 2
	if err := k8s.Update(ctx, c); err != nil {
		t.Errorf("raise shard: %v", err)
	}
	c = getCR(t, ns)
	c.Spec.Rekor.Shard = 1
	if err := k8s.Update(ctx, c); !apierrors.IsInvalid(err) {
		t.Errorf("lower shard: got %v, want Invalid", err)
	}
	c = getCR(t, ns)
	c.Spec.Rekor.Storage.Size = new(resource.MustParse("10Gi"))
	if err := k8s.Update(ctx, c); err != nil {
		t.Errorf("raise storage size: %v", err)
	}

	off := newLogInstance(ns)
	off.Name = "off"
	off.Spec.Rekor.Enabled = new(false)
	if err := k8s.Create(ctx, off); err != nil {
		t.Errorf("create with spec.rekor disabled: %v", err)
	}
	classed := newLogInstance(ns)
	classed.Name = "classed"
	classed.Spec.Rekor.Storage.StorageClassName = "fast"
	if err := k8s.Create(ctx, classed); err != nil {
		t.Fatal(err)
	}
	classed.Spec.Rekor.Storage.StorageClassName = "slow"
	if err := k8s.Update(ctx, classed); !apierrors.IsInvalid(err) {
		t.Errorf("change storageClassName: got %v, want Invalid", err)
	}
}

func TestRekorInstall(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	startOperator(t, createNamespace(t, "op"), nil)
	ns := createNamespace(t, "rekor")
	holdRollouts(t, ns)
	if err := k8s.Create(ctx, newLogInstance(ns)); err != nil {
		t.Fatal(err)
	}

	var d appsv1.Deployment
	eventually(t, 30*time.Second, "Rekor Deployment", func() error {
		return k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: shardDeployment}, &d)
	})
	profiles, _ := supported.Load()
	p, _ := profiles.Lookup("2.0")
	wantServer, _ := p.Image(versions.ImageRekor)
	wantNginx, _ := p.Image(versions.ImageNginx)
	if c := d.Spec.Template.Spec.Containers; len(c) != 2 || c[0].Image != wantServer || c[1].Image != wantNginx {
		t.Errorf("containers %v, want rekor-server %s and nginx %s", c, wantServer, wantNginx)
	}
	if d.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType || ptr.Deref(d.Spec.Replicas, 0) != 1 {
		t.Errorf("strategy %s, replicas %v: want one Recreate replica", d.Spec.Strategy.Type, d.Spec.Replicas)
	}

	origin := controller.RekorShardName("demo", 1) + "." + ns + ".svc"
	key := getSecret(t, ns, controller.RekorKeySecretName("demo", 1))
	k, err := pki.DecodeLogKey(key.Data)
	if err != nil {
		t.Fatal(err)
	}
	var record corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorLogName("demo", 1)}, &record); err != nil {
		t.Fatal(err)
	}
	var pvc corev1.PersistentVolumeClaim
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorShardName("demo", 1)}, &pvc); err != nil {
		t.Fatal(err)
	}
	for _, o := range []client.Object{key, &record, &pvc} {
		if len(o.GetOwnerReferences()) != 0 {
			t.Errorf("%T %s has an owner; deleting the instance would lose the log", o, o.GetName())
		}
	}
	if got := pvc.Spec.Resources.Requests[corev1.ResourceStorage]; got.Cmp(resource.MustParse("5Gi")) != 0 {
		t.Errorf("volume requests %s, want 5Gi", got.String())
	}

	tl, err := publishedLog(ctx, ns)
	if err != nil {
		t.Fatal(err)
	}
	logID := pki.LogID(origin, k.PublicKey())
	if tl.GetBaseUrl() != "http://"+origin || !bytes.Equal(tl.GetLogId().GetKeyId(), logID) {
		t.Errorf("trusted root log %s %x, want http://%s %x", tl.GetBaseUrl(), tl.GetLogId().GetKeyId(), origin, logID)
	}
	if tl.GetPublicKey().GetValidFor().GetStart() == nil || tl.GetPublicKey().GetValidFor().GetEnd() != nil {
		t.Errorf("validity %v, want a start and no end", tl.GetPublicKey().GetValidFor())
	}

	eventually(t, 10*time.Second, "RekorReady False while rolling out", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionRekorReady, metav1.ConditionFalse, "")
	})
	rollOutLog(t, ns)
	eventually(t, 30*time.Second, "Ready", func() error {
		cr := getCR(t, ns)
		if err := conditionIs(cr, pqcv1alpha1.ConditionReady, metav1.ConditionTrue, "AllComponentsReady"); err != nil {
			return err
		}
		if err := conditionIs(cr, pqcv1alpha1.ConditionRekorReady, metav1.ConditionTrue, "Available"); err != nil {
			return err
		}
		s := cr.Status.Rekor
		if s.URL != "http://"+origin || len(s.Shards) != 1 {
			return fmt.Errorf("rekor status %+v", s)
		}
		if sh := s.Shards[0]; sh.Stage != pqcv1alpha1.ShardActive || sh.Origin != origin ||
			sh.LogID != base64.StdEncoding.EncodeToString(logID) || sh.Algorithm != pqcv1alpha1.MLDSA44 {
			return fmt.Errorf("shard status %+v", sh)
		}
		return nil
	})
	var svc corev1.Service
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorShardName("demo", 1)}, &svc); err != nil {
		t.Fatal(err)
	}
	if ports := svc.Spec.Ports; len(ports) != 1 || ports[0].Port != 80 {
		t.Errorf("Service ports %v, want 80: the origin has no port", ports)
	}

	checkLogOutlivesInstance(t, ns, key, logID)
}

// checkLogOutlivesInstance recreates the instance over the shard it left,
// which keeps its key and log, then deletes the key: the operator issues no
// other for a shard that had one.
func checkLogOutlivesInstance(t *testing.T, ns string, key *corev1.Secret, logID []byte) {
	t.Helper()
	ctx := context.Background()
	if err := k8s.Delete(ctx, getCR(t, ns)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "instance gone", gone(&pqcv1alpha1.SecureSignPQC{Namespace: ns, Name: "demo"}))
	if err := k8s.Create(ctx, newLogInstance(ns)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "recreated instance lists the same log", func() error {
		tl, err := publishedLog(ctx, ns)
		if err != nil {
			return err
		}
		if !bytes.Equal(tl.GetLogId().GetKeyId(), logID) {
			return errors.New("trusted root lists a different log")
		}
		return nil
	})
	if again := getSecret(t, ns, controller.RekorKeySecretName("demo", 1)); again.UID != key.UID {
		t.Error("checkpoint key Secret was replaced")
	}

	if err := k8s.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "Degraded with the key gone", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionDegraded, metav1.ConditionTrue, "InvalidSigner")
	})
	var secrets corev1.SecretList
	if err := k8s.List(ctx, &secrets, client.InNamespace(ns), client.MatchingLabels{controller.LabelKeyRole: controller.RoleRekorKey}); err != nil {
		t.Fatal(err)
	}
	if len(secrets.Items) != 0 {
		t.Errorf("a new checkpoint key %s was issued for a shard that had one", secrets.Items[0].Name)
	}
}

// No entry may be written to a shard before the trusted root lists it:
// while the trusted root cannot be published, the shard does not start.
func TestRekorWaitsForTrustedRoot(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	var refuse atomic.Bool
	refuse.Store(true)
	var deploymentApplied atomic.Bool
	newClient := func(cfg *rest.Config, opts client.Options) (client.Client, error) {
		c, err := client.New(cfg, opts)
		if err != nil {
			return nil, err
		}
		w, err := client.NewWithWatch(cfg, client.Options{Scheme: opts.Scheme, Mapper: opts.Mapper})
		if err != nil {
			return nil, err
		}
		return interceptor.NewClient(withWatch{c, w}, interceptor.Funcs{
			Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
				if cm, ok := obj.(*corev1ac.ConfigMapApplyConfiguration); ok && ptr.Deref(cm.GetName(), "") == controller.TrustedRootName("demo") && refuse.Load() {
					return apierrors.NewServiceUnavailable("trusted root refused")
				}
				if d, ok := obj.(interface{ GetName() *string }); ok && ptr.Deref(d.GetName(), "") == shardDeployment {
					deploymentApplied.Store(true)
				}
				return c.Apply(ctx, obj, opts...)
			},
		}), nil
	}
	startOperator(t, createNamespace(t, "op"), func(o *Options) { o.Manager.NewClient = newClient })
	ns := createNamespace(t, "rekor-order")
	if err := k8s.Create(ctx, newLogInstance(ns)); err != nil {
		t.Fatal(err)
	}

	eventually(t, 30*time.Second, "log record", func() error {
		return k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorLogName("demo", 1)}, &corev1.ConfigMap{})
	})
	eventually(t, 30*time.Second, "Degraded while the trusted root is refused", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionDegraded, metav1.ConditionTrue, "ServiceUnavailable")
	})
	if deploymentApplied.Load() {
		t.Fatal("the shard's Deployment was applied before the trusted root listed it")
	}
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: shardDeployment}, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("Deployment before the trusted root: got %v, want NotFound", err)
	}

	refuse.Store(false)
	eventually(t, 60*time.Second, "Deployment once the trusted root lists the shard", func() error {
		return k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: shardDeployment}, &appsv1.Deployment{})
	})
	if _, err := publishedLog(ctx, ns); err != nil {
		t.Fatal(err)
	}
}

// readOnly reports whether a shard runs without rekor-server.
func readOnly(t *testing.T, ns string, shard int32) bool {
	t.Helper()
	var d appsv1.Deployment
	if err := k8s.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: controller.RekorShardName("demo", shard)}, &d); err != nil {
		t.Fatal(err)
	}
	return !slices.ContainsFunc(d.Spec.Template.Spec.Containers, func(c corev1.Container) bool { return c.Name == "rekor-server" })
}

// servedCheckpoints plays a stopped shard's nginx: each shard serves a
// checkpoint its key signed a minute ago, of a tree of three entries.
func servedCheckpoints(ctx context.Context, addr string) ([]byte, error) {
	u, err := url.Parse(addr)
	if err != nil {
		return nil, err
	}
	name, ns, _ := strings.Cut(strings.TrimSuffix(u.Host, ".svc"), ".")
	n, err := strconv.Atoi(name[strings.LastIndex(name, "-")+1:])
	if err != nil {
		return nil, err
	}
	shard := int32(n)
	var key corev1.Secret
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorKeySecretName("demo", shard)}, &key); err != nil {
		return nil, err
	}
	k, err := pki.DecodeLogKey(key.Data)
	if err != nil {
		return nil, err
	}
	var rec corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorLogName("demo", shard)}, &rec); err != nil {
		return nil, err
	}
	root := sha256.Sum256([]byte(addr))
	return pki.SignCheckpoint(tlog.Checkpoint{Origin: rec.Data["origin"], Size: 3, Hash: root[:]}, k, time.Now().Add(-time.Minute))
}

// shardStages returns each shard's stage, newest first.
func shardStages(cr *pqcv1alpha1.SecureSignPQC) string {
	s := make([]string, 0, len(cr.Status.Rekor.Shards))
	for _, sh := range cr.Status.Rekor.Shards {
		s = append(s, fmt.Sprintf("%d:%s", sh.Shard, sh.Stage))
	}
	return strings.Join(s, " ")
}

// A raised spec.rekor.shard starts a new shard while the old one takes
// entries; the old one turns read-only once the new one is available, and
// its validity ends once its writer has stopped. A raise during that waits.
func TestRekorShardRotation(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	startOperator(t, createNamespace(t, "op"), func(o *Options) { o.ReadCheckpoint = servedCheckpoints })
	ns := createNamespace(t, "rekor-rotate")
	holdRollouts(t, ns)
	if err := k8s.Create(ctx, newLogInstance(ns)); err != nil {
		t.Fatal(err)
	}
	rollOutShard(t, ns, 1)
	eventually(t, 30*time.Second, "shard 1 active", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionRekorShardRotation, metav1.ConditionFalse, "NoRotation")
	})
	key1 := getSecret(t, ns, controller.RekorKeySecretName("demo", 1))

	cr := getCR(t, ns)
	cr.Spec.Rekor.Shard = 2
	if err := k8s.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "shard 2 rolling out", func() error {
		cr := getCR(t, ns)
		if err := conditionIs(cr, pqcv1alpha1.ConditionRekorShardRotation, metav1.ConditionTrue, "RollingOut"); err != nil {
			return err
		}
		if got := shardStages(cr); got != "2:Pending 1:Active" {
			return fmt.Errorf("stages %s", got)
		}
		return nil
	})
	logs, err := publishedLogs(ctx, ns)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 || logs[0].GetPublicKey().GetValidFor().GetEnd() != nil || logs[1].GetPublicKey().GetValidFor().GetEnd() != nil {
		t.Fatalf("trusted root while shard 2 rolls out: %v", logs)
	}
	if readOnly(t, ns, 1) || readOnly(t, ns, 2) {
		t.Fatal("a shard is read-only before shard 2 is available")
	}
	if u := getCR(t, ns).Status.Rekor.URL; u != "http://"+controller.RekorShardName("demo", 1)+"."+ns+".svc" {
		t.Errorf("status url %s while shard 2 rolls out, want shard 1", u)
	}

	cr = getCR(t, ns)
	cr.Spec.Rekor.Shard = 3
	if err := k8s.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "shard 3 held", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionRekorShardRotation, metav1.ConditionTrue, "RotationHeld")
	})
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorLogName("demo", 3)}, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("shard 3 log record during the rotation to 2: got %v, want NotFound", err)
	}

	rollOutShard(t, ns, 2)
	waitReadOnly(t, ns, 1)
	var rec corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorLogName("demo", 1)}, &rec); err != nil {
		t.Fatal(err)
	}
	if _, ok := rec.Data["valid-to"]; ok {
		t.Fatal("shard 1's validity ended before its writer stopped")
	}
	if _, ok := rec.Data["checkpoint"]; ok {
		t.Fatal("shard 1's final checkpoint was signed before its writer stopped")
	}
	if u := getCR(t, ns).Status.Rekor.URL; u != "http://"+controller.RekorShardName("demo", 2)+"."+ns+".svc" {
		t.Errorf("status url %s once shard 2 is available, want shard 2", u)
	}

	stopped := time.Now().Truncate(time.Second)
	rollOutShard(t, ns, 1)
	eventually(t, 30*time.Second, "shard 1 frozen and shard 3 started", func() error {
		cr := getCR(t, ns)
		if got := shardStages(cr); got != "3:Pending 2:Active 1:Frozen" {
			return fmt.Errorf("stages %s", got)
		}
		return nil
	})
	checkShardOneFrozen(t, ns, stopped, key1)
	checkFrozenRollsOver(t, ns, 1)
	if !readOnly(t, ns, 1) || readOnly(t, ns, 2) || readOnly(t, ns, 3) {
		t.Error("only frozen shard 1 should be read-only while shard 3 rolls out")
	}

	rollOutShard(t, ns, 3)
	waitReadOnly(t, ns, 2)
	rollOutShard(t, ns, 2)
	eventually(t, 30*time.Second, "rotation to shard 3 done", func() error {
		cr := getCR(t, ns)
		if err := conditionIs(cr, pqcv1alpha1.ConditionRekorShardRotation, metav1.ConditionFalse, "NoRotation"); err != nil {
			return err
		}
		if got := shardStages(cr); got != "3:Active 2:Frozen 1:Frozen" {
			return fmt.Errorf("stages %s", got)
		}
		return conditionIs(cr, pqcv1alpha1.ConditionReady, metav1.ConditionTrue, "AllComponentsReady")
	})
}

func waitReadOnly(t *testing.T, ns string, shard int32) {
	t.Helper()
	eventually(t, 30*time.Second, fmt.Sprintf("shard %d read-only", shard), func() error {
		if !readOnly(t, ns, shard) {
			return fmt.Errorf("shard %d still takes entries", shard)
		}
		return nil
	})
}

// checkShardOneFrozen checks that frozen shard 1's validity ends no earlier
// than its writer stopped, in its record and the trusted root, that its
// record holds its last checkpoint signed again at that end, and that it
// kept its key.
func checkShardOneFrozen(t *testing.T, ns string, stopped time.Time, key1 *corev1.Secret) {
	t.Helper()
	ctx := context.Background()
	var rec corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorLogName("demo", 1)}, &rec); err != nil {
		t.Fatal(err)
	}
	end, err := time.Parse(time.RFC3339, rec.Data["valid-to"])
	if err != nil || end.Before(stopped) {
		t.Fatalf("shard 1 valid-to %q: %v, want at or after %v", rec.Data["valid-to"], err, stopped)
	}
	pub, err := pki.DecodeLogPublicKey([]byte(rec.Data[pki.PublicKeyPEM]))
	if err != nil {
		t.Fatal(err)
	}
	final, err := pki.OpenCheckpoint([]byte(rec.Data["checkpoint"]), rec.Data["origin"], pub)
	if err != nil {
		t.Fatalf("shard 1's final checkpoint: %v", err)
	}
	if final.Size != 3 || !final.Signed.Equal(end) {
		t.Errorf("final checkpoint of %d entries signed %v, want the served 3 signed at %v", final.Size, final.Signed, end)
	}
	logs, err := publishedLogs(ctx, ns)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 3 {
		t.Fatalf("trusted root lists %d logs, want 3", len(logs))
	}
	if e := logs[0].GetPublicKey().GetValidFor().GetEnd(); e == nil || !e.AsTime().Equal(end) {
		t.Errorf("shard 1 ends %v in the trusted root, want %v", e, end)
	}
	if again := getSecret(t, ns, controller.RekorKeySecretName("demo", 1)); again.UID != key1.UID {
		t.Error("frozen shard 1's key was replaced")
	}
}

// checkFrozenRollsOver checks that a frozen shard's template mounts its
// final checkpoint through a rolling update on the old pod's node, so it
// serves that checkpoint without waiting for the kubelet or stopping.
func checkFrozenRollsOver(t *testing.T, ns string, shard int32) {
	t.Helper()
	var d appsv1.Deployment
	key := client.ObjectKey{Namespace: ns, Name: controller.RekorShardName("demo", shard)}
	if err := k8s.Get(context.Background(), key, &d); err != nil {
		t.Fatal(err)
	}
	if s := d.Spec.Strategy; s.Type != appsv1.RollingUpdateDeploymentStrategyType || s.RollingUpdate == nil ||
		s.RollingUpdate.MaxUnavailable.IntValue() != 0 {
		t.Errorf("frozen shard %d strategy %+v, want a rolling update that keeps a pod serving", shard, s)
	}
	a := d.Spec.Template.Spec.Affinity
	if a == nil || a.PodAffinity == nil || !slices.ContainsFunc(a.PodAffinity.RequiredDuringSchedulingIgnoredDuringExecution,
		func(term corev1.PodAffinityTerm) bool {
			return term.TopologyKey == corev1.LabelHostname && term.LabelSelector != nil &&
				maps.Equal(term.LabelSelector.MatchLabels, d.Spec.Selector.MatchLabels)
		}) {
		t.Errorf("frozen shard %d affinity %+v, want its pods' node", shard, a)
	}
}

// With the Ingress on, a shard's origin is its own host, served over TLS:
// off OpenShift a shard waits for a certificate rather than be fixed in
// the trusted root at a plain HTTP URL. The Ingress that takes entries
// routes nothing else.
func TestRekorExternalShards(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	startOperator(t, createNamespace(t, "op"), nil)
	ns := createNamespace(t, "rekor-external")
	cr := newLogInstance(ns)
	cr.Spec.Rekor.Ingress = pqcv1alpha1.RekorIngressSpec{
		Enabled: true, Domain: "example.test",
	}
	if err := k8s.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "blocked without a certificate", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionReady, metav1.ConditionFalse, "IngressTLSRequired")
	})
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorLogName("demo", 1)}, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("log record without a certificate: got %v, want NotFound", err)
	}

	c := getCR(t, ns)
	c.Spec.Rekor.Ingress.TLSSecretName = "rekor-tls"
	if err := k8s.Update(ctx, c); err != nil {
		t.Fatal(err)
	}
	host := controller.RekorShardName("demo", 1) + "-" + ns + ".example.test"
	writeHost := controller.RekorName("demo") + "-" + ns + ".example.test"
	eventually(t, 30*time.Second, "shard 1 at its own host", func() error {
		tl, err := publishedLog(ctx, ns)
		if err != nil {
			return err
		}
		if tl.GetBaseUrl() != "https://"+host {
			return fmt.Errorf("trusted root lists %s, want https://%s", tl.GetBaseUrl(), host)
		}
		return nil
	})
	rollOutLog(t, ns)
	eventually(t, 30*time.Second, "Ready with its Ingresses", func() error {
		cr := getCR(t, ns)
		if err := conditionIs(cr, pqcv1alpha1.ConditionRekorIngressReady, metav1.ConditionTrue, "Applied"); err != nil {
			return err
		}
		s := cr.Status.Rekor
		if s.ExternalURL != "https://"+writeHost || s.URL != "http://"+controller.RekorShardName("demo", 1)+"."+ns+".svc" {
			return fmt.Errorf("rekor status %+v", s)
		}
		if len(s.Shards) != 1 || s.Shards[0].Origin != host || s.Shards[0].URL != "https://"+host {
			return fmt.Errorf("shards %+v", s.Shards)
		}
		return nil
	})
	for name, want := range map[string]struct{ host, path string }{
		controller.RekorName("demo"):         {writeHost, "/api/v2/log/entries"},
		controller.RekorShardName("demo", 1): {host, "/"},
	} {
		var ing networkingv1.Ingress
		if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &ing); err != nil {
			t.Fatal(err)
		}
		rules, tls := ing.Spec.Rules, ing.Spec.TLS
		if len(rules) != 1 || rules[0].Host != want.host || len(rules[0].HTTP.Paths) != 1 || rules[0].HTTP.Paths[0].Path != want.path ||
			rules[0].HTTP.Paths[0].Backend.Service.Name != controller.RekorShardName("demo", 1) {
			t.Errorf("Ingress %s rules %+v, want %s%s to shard 1", name, rules, want.host, want.path)
		}
		if len(tls) != 1 || tls[0].SecretName != "rekor-tls" || !slices.Equal(tls[0].Hosts, []string{want.host}) {
			t.Errorf("Ingress %s TLS %+v", name, tls)
		}
	}

	// host replaces the host that takes entries alone.
	c = getCR(t, ns)
	c.Spec.Rekor.Ingress.Host = "rekor.example.test"
	if err := k8s.Update(ctx, c); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the write Ingress at host", func() error {
		var ing networkingv1.Ingress
		if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorName("demo")}, &ing); err != nil {
			return err
		}
		if h := ing.Spec.Rules[0].Host; h != "rekor.example.test" {
			return fmt.Errorf("write Ingress host %s", h)
		}
		return nil
	})
	var shardIng networkingv1.Ingress
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorShardName("demo", 1)}, &shardIng); err != nil {
		t.Fatal(err)
	}
	if h := shardIng.Spec.Rules[0].Host; h != host {
		t.Errorf("shard 1 moved to %s with host set, want its origin %s", h, host)
	}
}
