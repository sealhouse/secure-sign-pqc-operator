//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	tlog "github.com/transparency-dev/formats/log"
	tlogproof "github.com/transparency-dev/formats/proof"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/controller"
)

// rekorAudience is the client ID the identity log's in-cluster issuer takes.
const rekorAudience = "sealhouse-e2e-rekor"

// TestRekorClusterIssuer writes an identity entry with a service account
// token from the cluster's own issuer, which the log reads, URL and keys,
// from the API server with its pod's token, and checks a token for another
// audience is refused. Two CI issuers, one with a built-in provider and one
// with its own, show the log loads their metadata.
func TestRekorClusterIssuer(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	issuerURL := clusterIssuerURL(t)

	cr := &pqcv1alpha1.SecureSignPQC{
		Namespace: namespace, Name: "e2e-oidc",
		Spec: pqcv1alpha1.SecureSignPQCSpec{
			Version: "2.0",
			Rekor:   pqcv1alpha1.RekorSpec{Storage: logStorage},
			OIDC: pqcv1alpha1.OIDCSpec{
				Issuers: []pqcv1alpha1.OIDCIssuer{
					{InCluster: true, ClientID: rekorAudience, Type: "kubernetes"},
					{IssuerURL: "https://token.actions.githubusercontent.com", ClientID: "sigstore",
						Type: "ci-provider", CIProvider: "github-workflow"},
					{IssuerURL: "https://ci.invalid", ClientID: "sigstore", Type: "ci-provider", CIProvider: "e2e-ci"},
				},
				CIProviders: []pqcv1alpha1.CIProvider{{
					Name: "e2e-ci", SubjectAlternativeNameTemplate: "{{ .url }}/{{ .pipeline }}",
					ExtensionTemplates: map[string]string{
						"source-repository-uri": "{{ .url }}/{{ .repository }}", "build-trigger": "trigger"},
					DefaultTemplateValues: map[string]string{"url": "https://ci.invalid"},
				}},
			},
		},
	}
	deleteInstance(t, cr)
	if err := k8s.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteInstance(t, cr) })
	if err := waitReady(ctx, cr); err != nil {
		t.Fatalf("instance not Ready: %v; conditions %+v", err, cr.Status.Conditions)
	}
	active, err := activeShard(cr)
	if err != nil {
		t.Fatal(err)
	}
	shard := controller.RekorShardName(cr.Name, active.Shard)
	var d appsv1.Deployment
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: cr.Namespace, Name: shard}, &d); err != nil {
		t.Fatal(err)
	}

	tl, err := trustedLog(ctx, cr, active.URL)
	if err != nil {
		t.Fatal(err)
	}
	logVerifier, origin, err := checkpointVerifier(tl)
	if err != nil {
		t.Fatal(err)
	}

	write := func(audience string) ([]byte, int, error) {
		tr, err := clientset.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, "default", &authenticationv1.TokenRequest{
			Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: ptr.To[int64](600)},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		msg := sha256.Sum256(fmt.Appendf(nil, "e2e oidc %d", time.Now().UnixNano()))
		body, err := json.Marshal(map[string]any{"oidc": map[string]any{"token": tr.Status.Token}, "message": msg[:]})
		if err != nil {
			t.Fatal(err)
		}
		return postEntry(ctx, cr.Namespace, shard, body)
	}

	raw, code, err := write(rekorAudience)
	if err != nil || code != 201 {
		logPods(t, ctx, cr.Namespace, d.Spec.Selector.MatchLabels)
		t.Fatalf("write entry with a service account token: HTTP %d: %v: %s", code, err, raw)
	}
	var pr tlogproof.TLogProof
	if err := pr.Unmarshal(raw); err != nil {
		t.Fatalf("response is not a tlog-proof: %v: %s", err, raw)
	}
	if _, _, _, err := tlog.ParseCheckpoint(pr.Checkpoint, origin, logVerifier); err != nil {
		t.Fatalf("checkpoint does not verify with the trusted root's key: %v", err)
	}
	claims := string(pr.ExtraData)
	identity := "https://kubernetes.io/namespaces/" + namespace + "/serviceaccounts/default"
	for _, want := range []string{"issuer:" + issuerURL, "identity:" + identity} {
		if !strings.Contains(claims, want) {
			t.Errorf("entry claims %q lack %q", claims, want)
		}
	}

	if raw, code, _ := write("another-audience"); code != 400 {
		t.Errorf("token for another audience: HTTP %d: %s", code, raw)
	}
}

// clusterIssuerURL returns the service account issuer advertised by the API server.
func clusterIssuerURL(t *testing.T) string {
	t.Helper()
	ctx := t.Context()
	raw, err := clientset.RESTClient().Get().AbsPath("/.well-known/openid-configuration").DoRaw(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Issuer == "" {
		t.Fatalf("the cluster's service account issuer is %q: %v", doc.Issuer, err)
	}
	return doc.Issuer
}
