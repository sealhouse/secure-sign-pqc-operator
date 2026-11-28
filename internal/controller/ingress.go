package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"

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

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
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

// ingressTarget is one component's Ingress.
type ingressTarget struct {
	spec pqcv1alpha1.IngressSpec
	// field is spec's path, for messages.
	field string
	// name names the Ingress, and service the Service it routes to.
	name, service string
	labels        map[string]string
	condition     string
}

func tsaIngressTarget(cr *pqcv1alpha1.SecureSignPQC) ingressTarget {
	return ingressTarget{
		spec: cr.Spec.TSA.Ingress, field: "spec.tsa.ingress", name: TSAName(cr.Name), service: TSAName(cr.Name),
		labels: tsaLabels(cr), condition: pqcv1alpha1.ConditionTSAIngressReady,
	}
}

// ingressHost is the target's host, or on OpenShift
// <service>-<namespace>.<cluster domain>.
func (r *SecureSignPQCReconciler) ingressHost(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, tgt ingressTarget, openshift bool) (string, error) {
	if h := tgt.spec.Host; h != "" {
		return h, nil
	}
	if openshift {
		domain, err := r.clusterDomain(ctx)
		if err != nil {
			return "", err
		}
		if domain != "" {
			label := tgt.name + "-" + cr.Namespace
			host := label + "." + domain
			if len(validation.IsDNS1123Label(label)) > 0 || len(validation.IsDNS1123Subdomain(host)) > 0 {
				return "", &blockedError{
					reason: "IngressHostTooLong",
					msg:    fmt.Sprintf("the default host %s is not a valid DNS name; set %s.host", host, tgt.field),
				}
			}
			return host, nil
		}
	}
	return "", &blockedError{
		reason: "IngressHostRequired",
		msg:    tgt.field + ".host is required: the cluster has no OpenShift ingress domain",
	}
}

func renderIngress(cr *pqcv1alpha1.SecureSignPQC, tgt ingressTarget, host string, openshift bool) *networkingv1ac.IngressApplyConfiguration {
	labels := maps.Clone(tgt.spec.Labels)
	if labels == nil {
		labels = map[string]string{}
	}
	maps.Copy(labels, tgt.labels)
	spec := networkingv1ac.IngressSpec().
		WithRules(networkingv1ac.IngressRule().
			WithHost(host).
			WithHTTP(networkingv1ac.HTTPIngressRuleValue().
				WithPaths(networkingv1ac.HTTPIngressPath().
					WithPath("/").
					WithPathType(networkingv1.PathTypePrefix).
					WithBackend(networkingv1ac.IngressBackend().
						WithService(networkingv1ac.IngressServiceBackend().
							WithName(tgt.service).
							WithPort(networkingv1ac.ServiceBackendPort().WithName("http")))))))
	ing := networkingv1ac.Ingress(tgt.name, cr.Namespace).
		WithLabels(labels).
		WithOwnerReferences(ownerReference(cr))
	if openshift {
		// The router's default certificate serves the Route.
		ing.WithAnnotations(map[string]string{routeTerminationAnnotation: "edge"})
		spec.WithTLS(networkingv1ac.IngressTLS())
	}
	return ing.WithSpec(spec)
}

// reconcileIngress applies the target's Ingress if it is enabled and sets
// its condition, and externalURL once the component is available. A spec
// it cannot act on is reported in the condition, not returned, so it never
// holds up the component.
func (r *SecureSignPQCReconciler) reconcileIngress(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, tgt ingressTarget, available bool, externalURL *string) error {
	if !tgt.spec.Enabled {
		meta.RemoveStatusCondition(&cr.Status.Conditions, tgt.condition)
		*externalURL = ""
		return nil
	}
	c := metav1.Condition{Type: tgt.condition, Status: metav1.ConditionFalse}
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
	c.Status, c.Reason, c.Message = metav1.ConditionTrue, "Applied", "Ingress serves "+url
	setCondition(cr, c)
	if available {
		*externalURL = url
	}
	return nil
}

func (r *SecureSignPQCReconciler) applyIngress(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, tgt ingressTarget) (string, error) {
	openshift, err := r.servesRoutes()
	if err != nil {
		return "", err
	}
	host, err := r.ingressHost(ctx, cr, tgt, openshift)
	if err != nil {
		return "", err
	}
	if err := r.Apply(ctx, renderIngress(cr, tgt, host, openshift), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return "", err
	}
	scheme := "http"
	if openshift {
		scheme = "https"
	}
	return scheme + "://" + host, nil
}
