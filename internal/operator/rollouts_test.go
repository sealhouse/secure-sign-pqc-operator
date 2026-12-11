package operator

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/controller"
)

// rollout plays the Deployment controller, which envtest lacks, for the
// running test's API server.
var rollout *rollouts

// rollouts reports every Deployment's current template as rolled out,
// except in held namespaces, where a template waits until the test
// releases its generation.
type rollouts struct {
	c       client.Client
	queue   workqueue.TypedInterface[types.NamespacedName]
	mu      sync.Mutex
	held    map[string]bool
	allowed map[types.NamespacedName]int64
}

// startRollouts runs rollouts against cfg until t ends. cfg is the API
// server's own address, so a test's proxy faults never slow it.
func startRollouts(t *testing.T, cfg *rest.Config, c client.Client) *rollouts {
	t.Helper()
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := &rollouts{
		c:       c,
		queue:   workqueue.NewTyped[types.NamespacedName](),
		held:    map[string]bool{},
		allowed: map[types.NamespacedName]int64{},
	}
	factory := informers.NewSharedInformerFactory(cs, 0)
	enqueue := func(obj any) {
		if d, ok := obj.(*appsv1.Deployment); ok {
			r.queue.Add(types.NamespacedName{Namespace: d.Namespace, Name: d.Name})
		}
	}
	if _, err := factory.Apps().V1().Deployments().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    enqueue,
		UpdateFunc: func(_, obj any) { enqueue(obj) },
		DeleteFunc: func(obj any) {
			if tomb, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = tomb.Obj
			}
			if d, ok := obj.(*appsv1.Deployment); ok {
				r.mu.Lock()
				delete(r.allowed, types.NamespacedName{Namespace: d.Namespace, Name: d.Name})
				r.mu.Unlock()
			}
		},
	}); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	factory.Start(stop)
	go func() {
		defer close(done)
		for {
			key, shutdown := r.queue.Get()
			if shutdown {
				return
			}
			if err := r.sync(key); err != nil {
				r.queue.Add(key)
			}
			r.queue.Done(key)
		}
	}()
	t.Cleanup(func() {
		close(stop)
		r.queue.ShutDown()
		<-done
		factory.Shutdown()
	})
	return r
}

// sync marks the Deployment's current generation available unless its
// namespace holds that generation back.
func (r *rollouts) sync(key types.NamespacedName) error {
	ctx := context.Background()
	var d appsv1.Deployment
	if err := r.c.Get(ctx, key, &d); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	r.mu.Lock()
	ok := !r.held[key.Namespace] || r.allowed[key] >= d.Generation
	r.mu.Unlock()
	n := ptr.Deref(d.Spec.Replicas, 1)
	want := appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: n, UpdatedReplicas: n, ReadyReplicas: n, AvailableReplicas: n}
	if !ok || d.Status.ObservedGeneration == want.ObservedGeneration && d.Status.Replicas == n &&
		d.Status.UpdatedReplicas == n && d.Status.AvailableReplicas == n {
		return nil
	}
	d.Status = want
	err := r.c.Status().Update(ctx, &d)
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// hold stops templates in ns from rolling out until release.
func (r *rollouts) hold(ns string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.held[ns] = true
}

// release lets d's current generation roll out in a held namespace.
func (r *rollouts) release(d *appsv1.Deployment) {
	key := types.NamespacedName{Namespace: d.Namespace, Name: d.Name}
	r.mu.Lock()
	if r.allowed[key] < d.Generation {
		r.allowed[key] = d.Generation
	}
	r.mu.Unlock()
	r.queue.Add(key)
}

// isHeld reports whether ns holds its rollouts.
func (r *rollouts) isHeld(ns string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held[ns]
}

// holdRollouts makes ns roll out only what the test releases, for a test
// that checks what happens before pods move to a new template.
func holdRollouts(t *testing.T, ns string) {
	t.Helper()
	rollout.hold(ns)
}

// rolledOut reports whether d's current template is available.
func rolledOut(d *appsv1.Deployment) bool {
	n := ptr.Deref(d.Spec.Replicas, 1)
	return d.Status.ObservedGeneration >= d.Generation && d.Status.Replicas == n &&
		d.Status.UpdatedReplicas == n && d.Status.AvailableReplicas == n
}

// rollOut waits for the TSA template that mounts the newest signer, and
// the Fulcio one that mounts the newest intermediate when the instance runs
// Fulcio, to roll out. In a held namespace it releases them.
func rollOut(t *testing.T, ns string) {
	t.Helper()
	rollOutWhen(t, ns, controller.TSAName("demo"), "TSA", func(ctx context.Context, d *appsv1.Deployment) error {
		return mountsNewest(d, "signer", "signer", func() (string, error) { return newestSigner(ctx, ns) })
	})
	spec := getCR(t, ns).Spec
	if !spec.Fulcio.Enabled || len(spec.OIDC.Issuers) == 0 {
		return
	}
	rollOutWhen(t, ns, controller.FulcioName("demo"), "Fulcio", func(ctx context.Context, d *appsv1.Deployment) error {
		return mountsNewest(d, "ca", "intermediate", func() (string, error) { return newestFulcioIntermediate(ctx, ns) })
	})
}

// rollOutTimeout bounds a wait for the operator to write a template; a slow
// API server takes many seconds per write.
const rollOutTimeout = 5 * time.Minute

// rollOutWhen waits until the Deployment exists and ready accepts its
// template, releases that template in a held namespace, and waits for it
// to roll out.
func rollOutWhen(t *testing.T, ns, name, what string, ready func(context.Context, *appsv1.Deployment) error) {
	t.Helper()
	ctx := context.Background()
	key := client.ObjectKey{Namespace: ns, Name: name}
	eventually(t, rollOutTimeout, what+" template rolled out", func() error {
		var d appsv1.Deployment
		if err := k8s.Get(ctx, key, &d); err != nil {
			return err
		}
		if err := ready(ctx, &d); err != nil {
			return err
		}
		if rollout.isHeld(ns) {
			rollout.release(&d)
		}
		if !rolledOut(&d) {
			return fmt.Errorf("%s generation %d not rolled out: %+v", what, d.Generation, d.Status)
		}
		return nil
	})
}

// mountsNewest checks that d's volume mounts the Secret newest names.
func mountsNewest(d *appsv1.Deployment, volume, what string, newest func() (string, error)) error {
	want, err := newest()
	if err != nil {
		return err
	}
	mounted := ""
	for _, v := range d.Spec.Template.Spec.Volumes {
		if v.Name == volume && v.Secret != nil {
			mounted = v.Secret.SecretName
		}
	}
	if mounted != want {
		return fmt.Errorf("template mounts %q, newest %s is %q", mounted, what, want)
	}
	return nil
}

// rollOutLog waits for shard 1's current template to roll out, releasing
// it in a held namespace.
func rollOutLog(t *testing.T, ns string) {
	t.Helper()
	rollOutShard(t, ns, 1)
}

// rollOutShard waits for a shard's current template to roll out,
// releasing it in a held namespace.
func rollOutShard(t *testing.T, ns string, shard int32) {
	t.Helper()
	rollOutWhen(t, ns, controller.RekorShardName("demo", shard), fmt.Sprintf("Rekor shard %d", shard),
		func(context.Context, *appsv1.Deployment) error { return nil })
}
