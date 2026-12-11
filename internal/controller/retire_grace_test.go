package controller

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
)

// Every component with CAs says how long its old pods' output stays usable.
func TestCAComponentsHaveRetirementGrace(t *testing.T) {
	for _, c := range caComponents {
		if c.retirementGrace <= 0 {
			t.Errorf("%s has no retirement grace", c.name)
		}
	}
}

// A retired intermediate's end is its component's grace after now, rounded
// up to the second.
func TestRetiredAtFollowsComponentGrace(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	cr := &pqcv1alpha1.SecureSignPQC{Namespace: "ns", Name: "demo"}
	now := time.Date(2026, 12, 8, 10, 0, 0, 500_000_000, time.UTC)
	for _, grace := range []time.Duration{30 * time.Second, 11 * time.Minute} {
		c := tsaCA
		c.retirementGrace = grace
		g := caGen{1, 1}
		cm := &corev1.ConfigMap{Namespace: cr.Namespace, Name: c.chainName(cr.Name, g)}
		k := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cm).Build()
		r := &SecureSignPQCReconciler{Client: k, APIReader: k}
		if err := r.markChainRetired(context.Background(), cr, c, g, now); err != nil {
			t.Fatal(err)
		}
		if err := k.Get(context.Background(), client.ObjectKeyFromObject(cm), cm); err != nil {
			t.Fatal(err)
		}
		want := now.Add(grace).Truncate(time.Second).Add(time.Second).Format(time.RFC3339)
		if got := cm.Annotations[AnnotationRetiredAt]; got != want {
			t.Errorf("grace %v: retired at %s, want %s", grace, got, want)
		}
	}
}
