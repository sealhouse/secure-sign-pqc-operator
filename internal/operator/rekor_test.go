package operator

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/encoding/protojson"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/controller"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/pki"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/versions"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/versions/supported"
)

// newLogInstance is an instance with the identity log alone.
func newLogInstance(ns string) *pqcv1alpha1.SecureSignPQC {
	return &pqcv1alpha1.SecureSignPQC{
		Namespace: ns, Name: "demo",
		Spec: pqcv1alpha1.SecureSignPQCSpec{Version: "2.0"},
	}
}

var shardDeployment = controller.RekorShardName("demo", 1)

// markLogAvailable plays the Deployment controller for shard 1.
func markLogAvailable(t *testing.T, ns string) {
	t.Helper()
	ctx := context.Background()
	eventually(t, 30*time.Second, "Rekor Deployment marked available", func() error {
		var d appsv1.Deployment
		if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: shardDeployment}, &d); err != nil {
			return err
		}
		d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		return k8s.Status().Update(ctx, &d)
	})
}

// publishedLog returns the trusted root's only transparency log.
func publishedLog(ctx context.Context, ns string) (*prototrustroot.TransparencyLogInstance, error) {
	var cm corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.TrustedRootName("demo")}, &cm); err != nil {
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
	c := getCR(t, ns)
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
	markLogAvailable(t, ns)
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
		if sh := s.Shards[0]; sh.Stage != pqcv1alpha1.KeyActive || sh.Origin != origin ||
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
