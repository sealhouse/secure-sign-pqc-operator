package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	networkingv1ac "k8s.io/client-go/applyconfigurations/networking/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
)

// routeTerminationAnnotation asks OpenShift's ingress-to-route controller
// for a Route that terminates TLS at the router.
const routeTerminationAnnotation = "route.openshift.io/termination"

var (
	routeGK         = schema.GroupKind{Group: "route.openshift.io", Kind: "Route"}
	clusterIngressV = schema.GroupVersionKind{Group: "config.openshift.io", Version: "v1", Kind: "Ingress"}
)

// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch;create;patch
// +kubebuilder:rbac:groups=config.openshift.io,resources=ingresses,verbs=get

// servesRoutes reports whether the cluster has OpenShift Routes.
func (r *SecureSignPQCReconciler) servesRoutes() (bool, error) {
	_, err := r.RESTMapper().RESTMapping(routeGK)
	if meta.IsNoMatchError(err) {
		return false, nil
	}
	return err == nil, err
}

// clusterDomain is the OpenShift cluster's ingress domain, or "" without one.
func (r *SecureSignPQCReconciler) clusterDomain(ctx context.Context) (string, error) {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(clusterIngressV)
	switch err := r.APIReader.Get(ctx, types.NamespacedName{Name: "cluster"}, u); {
	case meta.IsNoMatchError(err), apierrors.IsNotFound(err):
		return "", nil
	case err != nil:
		return "", err
	}
	domain, _, err := unstructured.NestedString(u.Object, "spec", "domain")
	return domain, err
}

// ingressTarget is one Ingress of a component.
type ingressTarget struct {
	spec pqcv1alpha1.IngressSpec
	// field is spec's path, for messages.
	field string
	// name names the Ingress, and service the Service it routes to.
	name, service string
	// host, when set, is the Ingress's host whatever spec says. Else
	// spec.host is, or <name>-<namespace> under domain, which defaults on
	// OpenShift to the cluster's; domainField is where domain is set, for
	// messages, and without one spec.host is.
	host                string
	domain, domainField string
	// paths are the path prefixes routed; none routes every path.
	paths     []string
	labels    map[string]string
	condition string
	// tlsRequired refuses a plain HTTP Ingress off OpenShift.
	tlsRequired bool
}

func tsaIngressTarget(cr *pqcv1alpha1.SecureSignPQC) ingressTarget {
	return ingressTarget{
		spec: cr.Spec.TSA.Ingress, field: "spec.tsa.ingress", name: TSAName(cr.Name), service: TSAName(cr.Name),
		labels: tsaLabels(cr), condition: pqcv1alpha1.ConditionTSAIngressReady,
	}
}

func fulcioIngressTarget(cr *pqcv1alpha1.SecureSignPQC) ingressTarget {
	return ingressTarget{
		spec: cr.Spec.Fulcio.Ingress, field: "spec.fulcio.ingress", name: FulcioName(cr.Name), service: FulcioName(cr.Name),
		labels: fulcioLabels(cr), condition: pqcv1alpha1.ConditionFulcioIngressReady,
	}
}

// ingressHost is the target's host, or <name>-<namespace> under its domain
// or OpenShift's.
func (r *SecureSignPQCReconciler) ingressHost(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, tgt ingressTarget, openshift bool) (string, error) {
	if tgt.host != "" {
		return tgt.host, nil
	}
	if h := tgt.spec.Host; h != "" {
		return h, nil
	}
	field := tgt.field + ".host"
	if tgt.domainField != "" {
		field = tgt.domainField
	}
	return r.domainHost(ctx, tgt.name+"-"+cr.Namespace, tgt.domain, field, openshift)
}

// domainHost is <label>.<domain>, domain defaulting on OpenShift to the
// cluster's ingress domain. field is what to set instead, for messages.
func (r *SecureSignPQCReconciler) domainHost(ctx context.Context, label, domain, field string, openshift bool) (string, error) {
	if domain == "" && openshift {
		d, err := r.clusterDomain(ctx)
		if err != nil {
			return "", err
		}
		domain = d
	}
	if domain == "" {
		return "", &blockedError{
			reason: "IngressHostRequired",
			msg:    field + " is required: the cluster has no OpenShift ingress domain",
		}
	}
	host := label + "." + domain
	if len(validation.IsDNS1123Label(label)) > 0 || len(validation.IsDNS1123Subdomain(host)) > 0 {
		return "", &blockedError{
			reason: "IngressHostTooLong",
			msg:    fmt.Sprintf("the default host %s is not a valid DNS name; set %s", host, field),
		}
	}
	return host, nil
}

// ingressTLSRequired refuses a component's plain HTTP Ingress.
func ingressTLSRequired(field string) error {
	return &blockedError{
		reason: "IngressTLSRequired",
		msg:    field + ".tlsSecretName is required: the cluster has no OpenShift router to terminate TLS",
	}
}

func renderIngress(cr *pqcv1alpha1.SecureSignPQC, tgt ingressTarget, host string, openshift bool) *networkingv1ac.IngressApplyConfiguration {
	labels := maps.Clone(tgt.spec.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	maps.Copy(labels, tgt.labels)
	paths := tgt.paths
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	rule := networkingv1ac.HTTPIngressRuleValue()
	for _, p := range paths {
		rule.WithPaths(networkingv1ac.HTTPIngressPath().
			WithPath(p).
			WithPathType(networkingv1.PathTypePrefix).
			WithBackend(networkingv1ac.IngressBackend().
				WithService(networkingv1ac.IngressServiceBackend().
					WithName(tgt.service).
					WithPort(networkingv1ac.ServiceBackendPort().WithName("http")))))
	}
	spec := networkingv1ac.IngressSpec().
		WithRules(networkingv1ac.IngressRule().WithHost(host).WithHTTP(rule))
	ing := networkingv1ac.Ingress(tgt.name, cr.Namespace).
		WithLabels(labels).
		WithOwnerReferences(ownerReference(cr))
	switch {
	case tgt.spec.TLSSecretName != "":
		spec.WithTLS(networkingv1ac.IngressTLS().WithHosts(host).WithSecretName(tgt.spec.TLSSecretName))
	case openshift:
		// The router's default certificate serves the Route.
		spec.WithTLS(networkingv1ac.IngressTLS())
	}
	if openshift {
		ing.WithAnnotations(map[string]string{routeTerminationAnnotation: "edge"})
	}
	return ing.WithSpec(spec)
}

// reconcileIngress applies a component's Ingresses if they are enabled and
// sets their condition, and externalURL, the first one's, once the
// component is available. A spec it cannot act on is reported in the
// condition, not returned, so it never holds up the component.
func (r *SecureSignPQCReconciler) reconcileIngress(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, tgts []ingressTarget, available bool, externalURL *string) error {
	if !tgts[0].spec.Enabled {
		meta.RemoveStatusCondition(&cr.Status.Conditions, tgts[0].condition)
		*externalURL = ""
		return nil
	}
	c := metav1.Condition{Type: tgts[0].condition, Status: metav1.ConditionFalse}
	urls := make([]string, 0, len(tgts))
	for _, tgt := range tgts {
		url, err := r.applyIngress(ctx, cr, tgt)
		if blocked, ok := errors.AsType[*blockedError](err); ok {
			c.Reason, c.Message = blocked.reason, blocked.msg
			setCondition(cr, c)
			return nil
		}
		if err != nil {
			c.Reason, c.Message = "ApplyFailed", err.Error()
			setCondition(cr, c)
			return err
		}
		urls = append(urls, url)
	}
	c.Status, c.Reason, c.Message = metav1.ConditionTrue, "Applied", "Ingress serves "+strings.Join(urls, ", ")
	setCondition(cr, c)
	if available {
		*externalURL = urls[0]
	}
	return nil
}

func (r *SecureSignPQCReconciler) applyIngress(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, tgt ingressTarget) (string, error) {
	openshift, err := r.servesRoutes()
	if err != nil {
		return "", err
	}
	if tgt.tlsRequired && !openshift && tgt.spec.TLSSecretName == "" {
		return "", ingressTLSRequired(tgt.field)
	}
	host, err := r.ingressHost(ctx, cr, tgt, openshift)
	if err != nil {
		return "", err
	}
	if err := r.Apply(ctx, renderIngress(cr, tgt, host, openshift), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return "", err
	}
	scheme := "http"
	if openshift || tgt.spec.TLSSecretName != "" {
		scheme = "https"
	}
	return scheme + "://" + host, nil
}
