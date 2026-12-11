/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/time/rate"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/tuning"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/versions"
)

// ControllerName names the controller, and labels its metrics, unless the
// reconciler sets Name.
const ControllerName = "securesignpqc"

// SecureSignPQCReconciler reconciles a SecureSignPQC object
type SecureSignPQCReconciler struct {
	client.Client
	// Name names the controller; empty is ControllerName.
	Name string
	// APIReader reads straight from the API server.
	APIReader client.Reader
	Recorder  events.EventRecorder
	Profiles  versions.Set
	// Settings are read on each use, so a ConcurrentReconciles change
	// needs a new controller and the rest apply at once.
	Settings *tuning.Live
	// Failures counts failed reconciles by reason; nil counts nothing.
	Failures *prometheus.CounterVec
	// ReadCheckpoint fetches a Rekor shard's checkpoint from its in-cluster
	// URL; nil is a plain HTTP GET.
	ReadCheckpoint func(ctx context.Context, url string) ([]byte, error)

	mu sync.Mutex
	// consecutiveFailures counts each instance's failed passes since its
	// last success, for Degraded. It is not the queue's requeue count,
	// which drives the backoff: a conflict is requeued but is no failure,
	// and an invalid signer Secret stays Degraded with no requeue.
	consecutiveFailures map[types.NamespacedName]int
}

// +kubebuilder:rbac:groups=pqc.rhtas.redhat.com,resources=securesignpqcs,verbs=get;list;watch
// +kubebuilder:rbac:groups=pqc.rhtas.redhat.com,resources=securesignpqcs/status,verbs=get;patch
// +kubebuilder:rbac:groups=pqc.rhtas.redhat.com,resources=securesignpqcs/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups="",resources=services,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile converges one SecureSignPQC on the profile for its spec.version.
func (r *SecureSignPQCReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	// Read from the API server: status is applied whole, so a stale read would
	// overwrite newer values.
	var cr pqcv1alpha1.SecureSignPQC
	if err := r.APIReader.Get(ctx, req.NamespacedName, &cr); err != nil {
		if apierrors.IsNotFound(err) {
			r.resetFailures(req.NamespacedName)
			return ctrl.Result{}, nil
		}
		cr.Namespace, cr.Name = req.Namespace, req.Name
		r.recordFailure(ctx, &cr, err)
		return ctrl.Result{}, err
	}
	if !cr.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	orig := cr.DeepCopy()

	profile, ok := r.Profiles.Lookup(cr.Spec.Version)
	if !ok {
		r.setBlocked(&cr, "UnsupportedVersion", fmt.Sprintf("this operator does not support version %q; supported: %v", cr.Spec.Version, r.Profiles.Versions()))
		return ctrl.Result{}, r.applyStatus(ctx, orig, &cr)
	}
	if cr.Status.Version != "" && !r.Profiles.CanMove(cr.Status.Version, cr.Spec.Version) {
		r.setBlocked(&cr, "UnsupportedTransition", fmt.Sprintf("cannot move from version %s to %s; move one version at a time", cr.Status.Version, cr.Spec.Version))
		return ctrl.Result{}, r.applyStatus(ctx, orig, &cr)
	}

	ready, errs := r.reconcileComponents(ctx, &cr, profile)
	switch blocked, failed, retry := sortErrors(errs); {
	case failed != nil:
		return r.failPass(ctx, orig, &cr, blocked, failed, retry)
	case blocked != nil:
		r.setBlocked(&cr, blocked.reason, blocked.msg)
		return ctrl.Result{}, r.applyStatus(ctx, orig, &cr)
	}

	r.setSucceeded(&cr)
	if ready {
		cr.Status.Version = cr.Spec.Version
		setCondition(&cr, metav1.Condition{
			Type: pqcv1alpha1.ConditionReady, Status: metav1.ConditionTrue,
			Reason: "AllComponentsReady", Message: "version " + cr.Spec.Version + " is running",
		})
	} else {
		setCondition(&cr, metav1.Condition{
			Type: pqcv1alpha1.ConditionReady, Status: metav1.ConditionFalse,
			Reason: "ComponentsProgressing", Message: "waiting for components to become available",
		})
	}
	cr.Status.ObservedGeneration = cr.Generation
	return ctrl.Result{}, r.applyStatus(ctx, orig, &cr)
}

// component is one operand an instance runs.
type component struct {
	what       string // its name in condition messages
	ready      string // its Ready condition
	capability versions.Capability
	enabled    func(*pqcv1alpha1.SecureSignPQC) bool
	conditions []string // removed while it is disabled
	// certificates is set for a component whose certificates the
	// CertificatesExpiring condition watches; it adds them to the expiry.
	certificates bool
	reconcile    func(*SecureSignPQCReconciler, context.Context, *pqcv1alpha1.SecureSignPQC, *versions.Profile, *expiry) (rollout, []ingressTarget, error)
	serving      func(*pqcv1alpha1.SecureSignPQC) // records its URL once available; may be nil
	externalURL  func(*pqcv1alpha1.SecureSignPQC) *string
}

var components = []component{{
	what: "timestamp authority", ready: pqcv1alpha1.ConditionTSAReady, capability: versions.CapabilityTSA,
	enabled: func(cr *pqcv1alpha1.SecureSignPQC) bool { return cr.Spec.Fulcio.Enabled },
	conditions: []string{pqcv1alpha1.ConditionTSAReady, pqcv1alpha1.ConditionTSAIngressReady,
		pqcv1alpha1.ConditionTSACARotation},
	certificates: true,
	reconcile: func(r *SecureSignPQCReconciler, ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, p *versions.Profile, ex *expiry) (rollout, []ingressTarget, error) {
		ro, err := r.reconcileTSA(ctx, cr, p, ex)
		return ro, []ingressTarget{tsaIngressTarget(cr)}, err
	},
	serving:     func(cr *pqcv1alpha1.SecureSignPQC) { cr.Status.TSA.URL = TSAURL(cr) },
	externalURL: func(cr *pqcv1alpha1.SecureSignPQC) *string { return &cr.Status.TSA.ExternalURL },
}, {
	what: "Fulcio", ready: pqcv1alpha1.ConditionFulcioReady, capability: versions.CapabilityFulcio,
	enabled: func(cr *pqcv1alpha1.SecureSignPQC) bool { return cr.Spec.Fulcio.Enabled },
	conditions: []string{pqcv1alpha1.ConditionFulcioReady, pqcv1alpha1.ConditionFulcioIngressReady,
		pqcv1alpha1.ConditionFulcioCARotation},
	certificates: true,
	reconcile: func(r *SecureSignPQCReconciler, ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, p *versions.Profile, ex *expiry) (rollout, []ingressTarget, error) {
		ro, err := r.reconcileFulcio(ctx, cr, p, ex)
		return ro, []ingressTarget{fulcioIngressTarget(cr)}, err
	},
	serving:     func(cr *pqcv1alpha1.SecureSignPQC) { cr.Status.Fulcio.URL = FulcioURL(cr) },
	externalURL: func(cr *pqcv1alpha1.SecureSignPQC) *string { return &cr.Status.Fulcio.ExternalURL },
}, {
	what: "identity log", ready: pqcv1alpha1.ConditionRekorReady, capability: versions.CapabilityRekor,
	enabled: func(cr *pqcv1alpha1.SecureSignPQC) bool { return cr.Spec.Rekor.IsEnabled() },
	conditions: []string{pqcv1alpha1.ConditionRekorReady, pqcv1alpha1.ConditionRekorIngressReady,
		pqcv1alpha1.ConditionRekorShardRotation},
	reconcile: func(r *SecureSignPQCReconciler, ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, p *versions.Profile, _ *expiry) (rollout, []ingressTarget, error) {
		return r.reconcileRekor(ctx, cr, p)
	},
	externalURL: func(cr *pqcv1alpha1.SecureSignPQC) *string { return &cr.Status.Rekor.ExternalURL },
}}

// reconcileComponents converges each enabled component on its own: one that
// fails or is refused does not hold up the others' rollouts, rotations and
// retirements. It reports whether all are available, and each one's error.
func (r *SecureSignPQCReconciler) reconcileComponents(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, profile *versions.Profile) (bool, []error) {
	return r.reconcileAll(ctx, cr, profile, components)
}

func (r *SecureSignPQCReconciler) reconcileAll(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, profile *versions.Profile, all []component) (bool, []error) {
	ready := true
	var errs []error
	ex := &expiry{soon: time.Now().Add(r.Settings.Load().ExpiryWarning)}
	watched := false
	for _, c := range all {
		ok, err := r.reconcileComponent(ctx, cr, profile, c, ex)
		ready = ready && ok
		if err != nil {
			errs = append(errs, err)
		}
		watched = watched || (c.certificates && c.enabled(cr) && profile.Has(c.capability))
	}
	switch {
	case len(ex.checks) > 0:
		r.checkExpiry(cr, ex.checks, ex.soon)
	case !watched:
		// No certificates are in use.
		meta.RemoveStatusCondition(&cr.Status.Conditions, pqcv1alpha1.ConditionCertificatesExpiring)
	}
	// Otherwise a component failed before it read its certificates: the
	// condition stays as it was.
	return ready, errs
}

// reconcileComponent reports whether c is available. A disabled component,
// or one the profile lacks, holds nothing back.
func (r *SecureSignPQCReconciler) reconcileComponent(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, profile *versions.Profile, c component, ex *expiry) (bool, error) {
	if !c.enabled(cr) {
		// Nothing runs for these conditions to describe.
		for _, t := range c.conditions {
			meta.RemoveStatusCondition(&cr.Status.Conditions, t)
		}
		return true, nil
	}
	if !profile.Has(c.capability) {
		return true, nil
	}
	ro, ingresses, err := c.reconcile(r, ctx, cr, profile, ex)
	if err != nil {
		return false, err
	}
	setComponent(cr, c.ready, ro, c.what)
	if ro.available && c.serving != nil {
		c.serving(cr)
	}
	return ro.available, r.reconcileIngress(ctx, cr, ingresses, ro.available, c.externalURL(cr))
}

// sortErrors separates refusals, which are not failures, from failures. It
// also reports whether any failure is worth retrying: an unusable signer
// Secret is not.
func sortErrors(errs []error) (blocked *blockedError, failed error, retry bool) {
	var fails []error
	for _, err := range errs {
		if b, ok := errors.AsType[*blockedError](err); ok {
			if blocked == nil {
				blocked = b
			}
			continue
		}
		fails = append(fails, err)
		if _, ok := errors.AsType[*invalidSignerError](err); !ok {
			retry = true
		}
	}
	switch len(fails) {
	case 0:
	case 1:
		failed = fails[0]
	default:
		failed = errors.Join(fails...)
	}
	return blocked, failed, retry
}

// failPass records a pass in which a component failed, showing any refusal
// on Ready without ending the run of failures.
func (r *SecureSignPQCReconciler) failPass(ctx context.Context, orig, cr *pqcv1alpha1.SecureSignPQC, blocked *blockedError, failed error, retry bool) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	if blocked != nil {
		// Not setBlocked: that would end the run of failures the other
		// component is still in.
		setCondition(cr, metav1.Condition{
			Type: pqcv1alpha1.ConditionReady, Status: metav1.ConditionFalse,
			Reason: blocked.reason, Message: blocked.msg,
		})
	}
	r.recordFailure(ctx, cr, failed)
	if err := r.applyStatus(ctx, orig, cr); err != nil {
		log.Error(err, "status update after reconcile failure")
	}
	if !retry {
		// Retrying cannot fix a bad Secret; its watch event requeues
		// this instance once someone does.
		log.Error(failed, "signer secret unusable")
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, failed
}

// setCondition sets c on cr, observed at cr's current generation, so a
// client can tell it from one an earlier spec left.
func setCondition(cr *pqcv1alpha1.SecureSignPQC, c metav1.Condition) {
	c.ObservedGeneration = cr.Generation
	meta.SetStatusCondition(&cr.Status.Conditions, c)
}

func setComponent(cr *pqcv1alpha1.SecureSignPQC, condType string, ro rollout, what string) {
	c := metav1.Condition{Type: condType}
	switch {
	case ro.available:
		c.Status, c.Reason, c.Message = metav1.ConditionTrue, "Available", what+" is available"
	case ro.reason != "":
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, ro.reason, what+" cannot roll out: "+ro.message
	default:
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, "Progressing", what+" is rolling out"
	}
	setCondition(cr, c)
}

// setSucceeded ends a run of failures.
func (r *SecureSignPQCReconciler) setSucceeded(cr *pqcv1alpha1.SecureSignPQC) {
	r.resetFailures(client.ObjectKeyFromObject(cr))
	setCondition(cr, metav1.Condition{
		Type: pqcv1alpha1.ConditionDegraded, Status: metav1.ConditionFalse,
		Reason: "ReconcileSucceeded", Message: "last reconcile succeeded",
	})
}

// setBlocked records a spec the operator will not act on. Refusing it is a
// successful pass.
func (r *SecureSignPQCReconciler) setBlocked(cr *pqcv1alpha1.SecureSignPQC, reason, msg string) {
	r.setSucceeded(cr)
	setCondition(cr, metav1.Condition{
		Type: pqcv1alpha1.ConditionReady, Status: metav1.ConditionFalse,
		Reason: reason, Message: msg,
	})
	cr.Status.ObservedGeneration = cr.Generation
}

// applyStatus applies cr's whole status, if it changed, and only to the
// object it was computed from: the status subresource ignores the UID, so
// without the resourceVersion a pass that read an instance since deleted
// would write its status onto one recreated under the same name. A
// conflict is retried after a fresh read.
func (r *SecureSignPQCReconciler) applyStatus(ctx context.Context, orig, cr *pqcv1alpha1.SecureSignPQC) error {
	if equality.Semantic.DeepEqual(orig.Status, cr.Status) {
		return nil
	}
	status, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&cr.Status)
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{Object: map[string]any{"status": status}}
	u.SetGroupVersionKind(pqcv1alpha1.GroupVersion.WithKind("SecureSignPQC"))
	u.SetNamespace(cr.Namespace)
	u.SetName(cr.Name)
	u.SetUID(cr.UID)
	u.SetResourceVersion(cr.ResourceVersion)
	if err := r.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return err
	}
	// A later apply in the same pass builds on this write.
	cr.ResourceVersion = u.GetResourceVersion()
	return nil
}

// FailureReasons is every value failureReason returns, so the failure
// metric's reason label has a fixed set of values.
var FailureReasons = []string{"InvalidSigner", "Conflict", "Forbidden", "TooManyRequests", "ServiceUnavailable", "Timeout", "InternalError", "ReconcileError"}

// NewFailureCounter returns the pqc_operator_reconcile_failures_total
// counter, with every reason present at zero.
func NewFailureCounter() *prometheus.CounterVec {
	c := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "pqc_operator_reconcile_failures_total",
		Help: "Failed SecureSignPQC reconciles by reason.",
	}, []string{"reason"})
	for _, r := range FailureReasons {
		c.WithLabelValues(r)
	}
	return c
}

// failureReason maps an error to the Degraded condition's reason and the
// failure metric's reason label.
func failureReason(err error) string {
	var invalid *invalidSignerError
	switch {
	case errors.As(err, &invalid):
		return "InvalidSigner"
	case apierrors.IsConflict(err):
		return "Conflict"
	case apierrors.IsForbidden(err):
		return "Forbidden"
	case apierrors.IsTooManyRequests(err):
		return "TooManyRequests"
	case apierrors.IsServiceUnavailable(err):
		return "ServiceUnavailable"
	case apierrors.IsTimeout(err), apierrors.IsServerTimeout(err), errors.Is(err, context.DeadlineExceeded):
		return "Timeout"
	case apierrors.IsInternalError(err):
		return "InternalError"
	}
	return "ReconcileError"
}

// recordFailure counts a failed pass.
func (r *SecureSignPQCReconciler) recordFailure(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, err error) {
	degradedAfter := r.Settings.Load().DegradedAfter
	reason := failureReason(err)
	if r.Failures != nil {
		r.Failures.WithLabelValues(reason).Inc()
	}
	if apierrors.IsConflict(err) {
		logf.FromContext(ctx).V(1).Info("conflict; retrying after a fresh read", "error", err.Error())
		return
	}
	key := client.ObjectKeyFromObject(cr)
	r.mu.Lock()
	if r.consecutiveFailures == nil {
		r.consecutiveFailures = map[types.NamespacedName]int{}
	}
	r.consecutiveFailures[key]++
	var invalid *invalidSignerError
	if errors.As(err, &invalid) && r.consecutiveFailures[key] < degradedAfter {
		// Not transient: no retry is coming, so report it at once.
		r.consecutiveFailures[key] = degradedAfter
	}
	n := r.consecutiveFailures[key]
	r.mu.Unlock()

	if n >= degradedAfter {
		setCondition(cr, metav1.Condition{
			Type: pqcv1alpha1.ConditionDegraded, Status: metav1.ConditionTrue,
			Reason: reason, Message: fmt.Sprintf("%d consecutive failures; last: %v", n, err),
		})
		if n == degradedAfter && r.Recorder != nil {
			r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, reason, "Reconcile", "%v", err)
		}
	}
}

func (r *SecureSignPQCReconciler) resetFailures(key types.NamespacedName) {
	r.mu.Lock()
	delete(r.consecutiveFailures, key)
	r.mu.Unlock()
}

// keyToInstance maps a key Secret, chain or log record, trusted root, or a
// Rekor volume or configuration to its SecureSignPQC.
func keyToInstance(_ context.Context, obj client.Object) []reconcile.Request {
	labels := obj.GetLabels()
	name, ok := labels[LabelInstance]
	if !ok {
		return nil
	}
	role := labels[LabelKeyRole]
	owned := role == RoleTSASigner || role == RoleRekorKey || role == RoleRekorLog ||
		labels[LabelName] == "trusted-root" || labels[LabelName] == rekorAppName || labels[LabelName] == fulcioAppName ||
		slices.ContainsFunc(caComponents, func(c caComponent) bool { return c.ownsRole(role) })
	if !owned {
		return nil
	}
	return []reconcile.Request{{Namespace: obj.GetNamespace(), Name: name}}
}

// RateLimiter is the per-object exponential backoff, capped at
// backoff_max, combined with an overall token bucket. Each requeue uses the
// current settings.
func RateLimiter(l *tuning.Live) workqueue.TypedRateLimiter[reconcile.Request] {
	s := l.Load()
	return &rateLimiter{
		settings: l,
		failures: map[reconcile.Request]int{},
		bucket:   rate.NewLimiter(rate.Limit(s.QueueQPS), s.QueueBurst),
	}
}

type rateLimiter struct {
	settings *tuning.Live
	mu       sync.Mutex
	failures map[reconcile.Request]int
	bucket   *rate.Limiter
}

func (r *rateLimiter) When(item reconcile.Request) time.Duration {
	s := r.settings.Load()
	r.mu.Lock()
	exp := r.failures[item]
	r.failures[item] = exp + 1
	if r.bucket.Limit() != rate.Limit(s.QueueQPS) {
		r.bucket.SetLimit(rate.Limit(s.QueueQPS))
	}
	if r.bucket.Burst() != s.QueueBurst {
		r.bucket.SetBurst(s.QueueBurst)
	}
	r.mu.Unlock()
	backoff := s.BackoffMax
	if d := float64(s.BackoffBase) * math.Pow(2, float64(exp)); d < float64(s.BackoffMax) {
		backoff = time.Duration(d)
	}
	return max(backoff, r.bucket.Reserve().Delay())
}

func (r *rateLimiter) Forget(item reconcile.Request) {
	r.mu.Lock()
	delete(r.failures, item)
	r.mu.Unlock()
}

func (r *rateLimiter) NumRequeues(item reconcile.Request) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failures[item]
}

// SetupWithManager sets up the controller with the Manager.
func (r *SecureSignPQCReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&pqcv1alpha1.SecureSignPQC{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{}, predicate.LabelChangedPredicate{}, predicate.AnnotationChangedPredicate{}))).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&networkingv1.Ingress{}).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(keyToInstance)).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(keyToInstance)).
		Watches(&corev1.PersistentVolumeClaim{}, handler.EnqueueRequestsFromMapFunc(keyToInstance)).
		WithOptions(controller.Options{
			MaxConcurrentReconciles: r.Settings.Load().ConcurrentReconciles,
			RateLimiter:             RateLimiter(r.Settings),
		}).
		Named(cmp.Or(r.Name, ControllerName)).
		Complete(r)
}
