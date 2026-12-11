package operator

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/controller"
)

func certPEM(t *testing.T, host string) string {
	t.Helper()
	cert, _, err := certutil.GenerateSelfSignedCertKey(host, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return string(cert)
}

// shardIssuerState is what the shard's pod template does with the issuers:
// whether it mounts the token, and its configuration hash.
type shardIssuerState struct {
	token bool
	hash  string
}

func shardIssuers(ctx context.Context, ns string) (shardIssuerState, error) {
	var d appsv1.Deployment
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: shardDeployment}, &d); err != nil {
		return shardIssuerState{}, err
	}
	return shardIssuerState{
		token: ptr.Deref(d.Spec.Template.Spec.AutomountServiceAccountToken, true),
		hash:  d.Spec.Template.Annotations[controller.RekorConfigHashAnnotation],
	}, nil
}

// An in-cluster issuer gives the pod taking entries its token, and a
// ci-provider issuer brings its provider's metadata. The API refuses an
// in-cluster issuer that is not of type kubernetes, has a caCert, or is a
// second, an issuer without a URL that is not in-cluster, a ciProvider that
// does not match the type, the old CI types and deprecated extension names;
// the operator refuses an unknown CI provider and a bad caCert. Removing
// the issuers restores the pod as it was.
func TestRekorOIDCIssuers(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	startOperator(t, createNamespace(t, "op"), nil)
	ns := createNamespace(t, "issuers")
	if err := k8s.Create(ctx, newLogInstance(ns)); err != nil {
		t.Fatal(err)
	}
	var before shardIssuerState
	eventually(t, 30*time.Second, "Rekor Deployment", func() (err error) {
		before, err = shardIssuers(ctx, ns)
		return err
	})
	if before.token {
		t.Fatalf("no issuers: %+v", before)
	}

	cluster := pqcv1alpha1.OIDCIssuer{InCluster: true, ClientID: "rekor", Type: "kubernetes"}
	setSpec(t, ns, func(s *pqcv1alpha1.SecureSignPQCSpec) { s.OIDC.Issuers = []pqcv1alpha1.OIDCIssuer{cluster} })
	eventually(t, 30*time.Second, "token mounted", func() error {
		s, err := shardIssuers(ctx, ns)
		if err == nil && !s.token {
			err = fmt.Errorf("%+v", s)
		}
		return err
	})
	var record corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorConfigName("demo")}, &record); err != nil {
		t.Fatal(err)
	}
	if file := record.Data["oidc-config.json"]; !strings.Contains(file, `"InCluster":true`) {
		t.Errorf("issuer file %s", file)
	}

	external := pqcv1alpha1.OIDCIssuer{IssuerURL: "https://accounts.example", ClientID: "rekor", Type: "email"}
	for _, c := range []struct {
		issuers []pqcv1alpha1.OIDCIssuer
		want    string
	}{
		{[]pqcv1alpha1.OIDCIssuer{{InCluster: true, ClientID: "rekor", Type: "email"}}, "has type kubernetes"},
		{[]pqcv1alpha1.OIDCIssuer{{InCluster: true, ClientID: "rekor", Type: "kubernetes", CACert: certPEM(t, "a")}}, "not caCert"},
		{[]pqcv1alpha1.OIDCIssuer{cluster, {InCluster: true, IssuerURL: "https://k.example", ClientID: "b", Type: "kubernetes"}}, "only one issuer can be in-cluster"},
		{[]pqcv1alpha1.OIDCIssuer{{ClientID: "rekor", Type: "email"}}, "issuerURL is required"},
		{[]pqcv1alpha1.OIDCIssuer{external, external}, "listed once"},
		{[]pqcv1alpha1.OIDCIssuer{{IssuerURL: "https://ci.example", ClientID: "rekor", Type: "ci-provider"}}, "ciProvider is set exactly when"},
		{[]pqcv1alpha1.OIDCIssuer{{IssuerURL: "https://ci.example", ClientID: "rekor", Type: "email", CIProvider: "github-workflow"}}, "ciProvider is set exactly when"},
		{[]pqcv1alpha1.OIDCIssuer{{IssuerURL: "https://ci.example", ClientID: "rekor", Type: "github-workflow"}}, "Unsupported value"},
	} {
		cr := getCR(t, ns)
		cr.Spec.OIDC.Issuers = c.issuers
		if err := k8s.Update(ctx, cr); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("want %q: %v", c.want, err)
		}
	}

	cr := getCR(t, ns)
	cr.Spec.OIDC.CIProviders = []pqcv1alpha1.CIProvider{{Name: "tekton", SubjectAlternativeNameTemplate: "{{ .sub }}",
		ExtensionTemplates: map[string]string{"github-workflow-sha": "sha"}}}
	if err := k8s.Update(ctx, cr); err == nil || !strings.Contains(err.Error(), "Fulcio's extension names") {
		t.Errorf("deprecated extension name: %v", err)
	}

	ci := pqcv1alpha1.OIDCIssuer{IssuerURL: "https://token.actions.githubusercontent.com", ClientID: "sigstore", Type: "ci-provider", CIProvider: "github-workflow"}
	setSpec(t, ns, func(s *pqcv1alpha1.SecureSignPQCSpec) { s.OIDC.Issuers = []pqcv1alpha1.OIDCIssuer{cluster, ci} })
	eventually(t, 30*time.Second, "CI provider metadata rendered", func() error {
		if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.RekorConfigName("demo")}, &record); err != nil {
			return err
		}
		if !strings.Contains(record.Data["oidc-config.json"], `"CIIssuerMetadata":{"github-workflow":`) {
			return fmt.Errorf("issuer file %s", record.Data["oidc-config.json"])
		}
		return nil
	})

	unknown := ci
	unknown.CIProvider = "tekton"
	setSpec(t, ns, func(s *pqcv1alpha1.SecureSignPQCSpec) { s.OIDC.Issuers = []pqcv1alpha1.OIDCIssuer{unknown} })
	eventually(t, 30*time.Second, "unknown CI provider refused", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionReady, metav1.ConditionFalse, "InvalidOIDCIssuer")
	})

	bad := external
	bad.CACert = certPEM(t, "a") + "junk"
	setSpec(t, ns, func(s *pqcv1alpha1.SecureSignPQCSpec) { s.OIDC.Issuers = []pqcv1alpha1.OIDCIssuer{cluster, bad} })
	eventually(t, 30*time.Second, "bad caCert refused", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionReady, metav1.ConditionFalse, "InvalidOIDCIssuer")
	})

	setSpec(t, ns, func(s *pqcv1alpha1.SecureSignPQCSpec) { s.OIDC.Issuers = nil })
	eventually(t, 30*time.Second, "pod as before the issuers", func() error {
		s, err := shardIssuers(ctx, ns)
		if err == nil && s != before {
			err = fmt.Errorf("%+v, want %+v", s, before)
		}
		return err
	})
}
