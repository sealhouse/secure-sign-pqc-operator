package operator

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
)

// testIssuer is an OIDC issuer for Fulcio's configuration. envtest runs no
// pods, so Fulcio never fetches it.
var testIssuer = pqcv1alpha1.OIDCIssuer{IssuerURL: "https://your-oidc-issuer-url", ClientID: "trusted-artifact-signer", Type: "email"}

// newInstance is an instance with the TSA and Fulcio and without the
// identity log, which rekor_test.go covers.
func newInstance(ns string) *pqcv1alpha1.SecureSignPQC {
	return &pqcv1alpha1.SecureSignPQC{
		Namespace: ns, Name: "demo",
		Spec: pqcv1alpha1.SecureSignPQCSpec{
			Version: "2.0", Fulcio: pqcv1alpha1.FulcioSpec{Enabled: true},
			OIDC:  pqcv1alpha1.OIDCSpec{Issuers: []pqcv1alpha1.OIDCIssuer{testIssuer}},
			Rekor: pqcv1alpha1.RekorSpec{Enabled: new(false)},
		},
	}
}

func getCR(t *testing.T, ns string) *pqcv1alpha1.SecureSignPQC {
	t.Helper()
	var cr pqcv1alpha1.SecureSignPQC
	if err := k8s.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: "demo"}, &cr); err != nil {
		t.Fatal(err)
	}
	return &cr
}

func conditionIs(cr *pqcv1alpha1.SecureSignPQC, condType string, status metav1.ConditionStatus, reason string) error {
	c := meta.FindStatusCondition(cr.Status.Conditions, condType)
	if c == nil {
		return fmt.Errorf("no %s condition", condType)
	}
	if c.Status != status || (reason != "" && c.Reason != reason) {
		return fmt.Errorf("%s is %s/%s (%s), want %s/%s", condType, c.Status, c.Reason, c.Message, status, reason)
	}
	return nil
}

func setSpec(t *testing.T, ns string, edit func(*pqcv1alpha1.SecureSignPQCSpec)) {
	t.Helper()
	eventually(t, 10*time.Second, "spec update", func() error {
		cr := getCR(t, ns)
		edit(&cr.Spec)
		return k8s.Update(context.Background(), cr)
	})
}

func signerStatus(cr *pqcv1alpha1.SecureSignPQC) string {
	parts := make([]string, 0, len(cr.Status.TSA.Signers))
	for _, k := range cr.Status.TSA.Signers {
		parts = append(parts, fmt.Sprintf("%d:%s:%s", k.Generation, k.Algorithm, k.Stage))
	}
	return strings.Join(parts, ",")
}

// newLogInstance is an instance with the identity log alone.
func newLogInstance(ns string) *pqcv1alpha1.SecureSignPQC {
	return &pqcv1alpha1.SecureSignPQC{
		Namespace: ns, Name: "demo",
		Spec: pqcv1alpha1.SecureSignPQCSpec{Version: "2.0"},
	}
}
