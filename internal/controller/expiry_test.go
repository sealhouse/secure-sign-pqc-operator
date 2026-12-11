package controller

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/tuning"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/versions"
)

// fakeComponent adds checks, if any, and then fails with err, if set.
func fakeComponent(name string, certificates, enabled bool, checks []expiryCheck, err error) component {
	url := ""
	return component{
		what: name, ready: name + "Ready", capability: versions.CapabilityTSA, certificates: certificates,
		enabled: func(*pqcv1alpha1.SecureSignPQC) bool { return enabled },
		reconcile: func(_ *SecureSignPQCReconciler, _ context.Context, _ *pqcv1alpha1.SecureSignPQC, _ *versions.Profile, ex *expiry) (rollout, []ingressTarget, error) {
			ex.add(checks...)
			return rollout{available: true}, []ingressTarget{{condition: name + "IngressReady"}}, err
		},
		externalURL: func(*pqcv1alpha1.SecureSignPQC) *string { return &url },
	}
}

func expiring(what string, in time.Duration) expiryCheck {
	return expiryCheck{what: what, cert: &x509.Certificate{NotAfter: time.Now().Add(in)}, fix: "fix " + what, caFix: true}
}

// The condition reports the first certificate to expire across every
// component, stays as it was when a component that has certificates fails
// before reading them, and goes once no component has certificates in use.
func TestReconcileAllExpiry(t *testing.T) {
	profile := &versions.Profile{Capabilities: []versions.Capability{versions.CapabilityTSA}}
	year := 365 * 24 * time.Hour
	failed := errors.New("CA Secret unreadable")
	for name, tc := range map[string]struct {
		before     *metav1.Condition
		components []component
		status     metav1.ConditionStatus // "" for no condition
		says       string
	}{
		"first of two components": {nil, []component{
			fakeComponent("a", true, true, []expiryCheck{expiring("a's CA", year)}, nil),
			fakeComponent("b", true, true, []expiryCheck{expiring("b's CA", time.Hour)}, nil),
		}, metav1.ConditionTrue, "b's CA"},
		"none expiring": {nil, []component{
			fakeComponent("a", true, true, []expiryCheck{expiring("a's CA", year)}, nil),
		}, metav1.ConditionFalse, "a's CA"},
		"checks kept when the component fails later": {nil, []component{
			fakeComponent("a", true, true, []expiryCheck{expiring("a's CA", time.Hour)}, failed),
		}, metav1.ConditionTrue, "a's CA"},
		"failed before reading certificates": {
			&metav1.Condition{Type: pqcv1alpha1.ConditionCertificatesExpiring, Status: metav1.ConditionTrue, Reason: "CAExpiring", Message: "earlier"},
			[]component{fakeComponent("a", true, true, nil, failed)},
			metav1.ConditionTrue, "earlier"},
		"certificate components disabled": {
			&metav1.Condition{Type: pqcv1alpha1.ConditionCertificatesExpiring, Status: metav1.ConditionTrue, Reason: "CAExpiring", Message: "earlier"},
			[]component{fakeComponent("a", true, false, nil, nil), fakeComponent("log", false, true, nil, nil)},
			"", ""},
	} {
		r := &SecureSignPQCReconciler{Settings: tuning.NewLive(tuning.Defaults()), Recorder: &recordedEvents{}}
		cr := testInstance()
		if tc.before != nil {
			meta.SetStatusCondition(&cr.Status.Conditions, *tc.before)
		}
		r.reconcileAll(context.Background(), cr, profile, tc.components)
		c := meta.FindStatusCondition(cr.Status.Conditions, pqcv1alpha1.ConditionCertificatesExpiring)
		switch {
		case tc.status == "" && c != nil:
			t.Errorf("%s: condition %+v, want none", name, c)
		case tc.status != "" && (c == nil || c.Status != tc.status || !strings.Contains(c.Message, tc.says)):
			t.Errorf("%s: condition %+v, want %s saying %q", name, c, tc.status, tc.says)
		}
	}
}

// Only components that have certificates feed the condition, and none
// removes it with its own conditions.
func TestComponentsExpiry(t *testing.T) {
	for _, c := range components {
		want := c.capability == versions.CapabilityTSA || c.capability == versions.CapabilityFulcio
		if c.certificates != want {
			t.Errorf("%s: certificates %v", c.what, c.certificates)
		}
		if slices.Contains(c.conditions, pqcv1alpha1.ConditionCertificatesExpiring) {
			t.Errorf("%s removes CertificatesExpiring with its own conditions", c.what)
		}
	}
}
