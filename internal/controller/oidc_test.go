package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/utils/ptr"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
)

func testCertPEM(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestCheckCertificates(t *testing.T) {
	a, b := testCertPEM(t, "a"), testCertPEM(t, "b")
	block, _ := pem.Decode([]byte(a))
	corrupt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes[:len(block.Bytes)/2]}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}))
	for _, c := range []struct {
		name, bundle string
		ok           bool
	}{
		{"one", a, true},
		{"two, spaced", a + "\n\n" + b + "\n", true},
		{"empty", "  \n", false},
		{"text after", a + "trailing", false},
		{"corrupt second", a + corrupt, false},
		{"a key", a + key, false},
	} {
		if err := checkCertificates([]byte(c.bundle)); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestLoadOIDCConfig(t *testing.T) {
	if got, err := loadOIDCConfig("f", nil, nil); err != nil || got.file != rekorNoIssuers || got.inCluster {
		t.Fatalf("no issuers render %+v, %v; want %q", got, err, rekorNoIssuers)
	}
	ca := testCertPEM(t, "issuer")
	issuers := []pqcv1alpha1.OIDCIssuer{
		{IssuerURL: "https://z.example", ClientID: "sigstore", Type: "email", CACert: ca},
		{InCluster: true, ClientID: "rekor", Type: "kubernetes"},
	}
	c, err := loadOIDCConfig("f", issuers, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.inCluster {
		t.Error("an in-cluster issuer is not marked")
	}
	var got struct{ OIDCIssuers map[string]map[string]any }
	if err := json.Unmarshal([]byte(c.file), &got); err != nil {
		t.Fatal(err)
	}
	if z := got.OIDCIssuers["https://z.example"]; z["ClientID"] != "sigstore" || z["Type"] != "email" || z["CACert"] != ca || z["InCluster"] != nil {
		t.Errorf("z.example %v", z)
	}
	if k := got.OIDCIssuers[inClusterKey]; k["Type"] != "kubernetes" || k["ClientID"] != "rekor" || k["InCluster"] != true || k["IssuerURL"] != nil {
		t.Errorf("in-cluster issuer %v", k)
	}
	if again, _ := loadOIDCConfig("f", []pqcv1alpha1.OIDCIssuer{issuers[1], issuers[0]}, nil); again != c {
		t.Error("the order of the list changes the file")
	}

	named := []pqcv1alpha1.OIDCIssuer{{IssuerURL: "https://kubernetes.default.svc", InCluster: true, ClientID: "rekor", Type: "kubernetes"}}
	if c, _ := loadOIDCConfig("f", named, nil); !strings.Contains(c.file, `"https://kubernetes.default.svc":{"IssuerURL":"https://kubernetes.default.svc"`) {
		t.Errorf("an in-cluster issuer with a URL is not keyed by it: %s", c.file)
	}

	issuers[0].CACert = ca + "trailing"
	_, err = loadOIDCConfig("spec.oidc.issuers", issuers, nil)
	var blocked *blockedError
	if !errors.As(err, &blocked) || blocked.reason != "InvalidOIDCIssuer" || !strings.Contains(blocked.msg, "spec.oidc.issuers[0].caCert") {
		t.Errorf("bad caCert: %v", err)
	}
}

// Only the pod that takes entries reads the issuers, and only an in-cluster
// issuer gives it its service account token.
func TestRekorDeploymentIssuers(t *testing.T) {
	cr := testInstance()
	rec := testLogRecord(t, 1, "demo-rekor-1.ns.svc")
	render := func(frozen bool, oidc oidcConfig) (bool, string) {
		t.Helper()
		d, err := rekorDeployment(cr, rec, "demo-rekor-key-1", "r@sha256:1", "n@sha256:2", "on", frozen, oidc)
		if err != nil {
			t.Fatal(err)
		}
		return ptr.Deref(d.Spec.Template.Spec.AutomountServiceAccountToken, true), d.Spec.Template.Annotations[RekorConfigHashAnnotation]
	}

	token, noneHash := render(false, oidcConfig{file: rekorNoIssuers})
	if token {
		t.Error("no issuers mount the token")
	}
	if want := configHash(rekorConfigData(rekorNoIssuers)); noneHash != want {
		t.Errorf("no issuers hash %s, want the configuration's %s, so an upgrade replaces no pod", noneHash, want)
	}

	other, err := loadOIDCConfig("f", []pqcv1alpha1.OIDCIssuer{{IssuerURL: "https://accounts.example", ClientID: "c", Type: "email"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, otherHash := render(false, other)
	if token {
		t.Error("an external issuer mounts the token")
	}
	if otherHash == noneHash {
		t.Error("a new issuer does not replace the pod")
	}

	cluster, err := loadOIDCConfig("f", []pqcv1alpha1.OIDCIssuer{{InCluster: true, ClientID: "c", Type: "kubernetes"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token, h := render(false, cluster); !token || h == otherHash {
		t.Errorf("in-cluster issuer: token %v, pod replaced %v", token, h != otherHash)
	}
	if token, h := render(true, cluster); token || h != noneHash {
		t.Errorf("frozen shard: token %v, hash moved with the issuers: %v", token, h != noneHash)
	}
}

// A ci-provider issuer brings its provider's metadata into the file: one in
// ciProviders over a built-in one of the same name, and only those named.
func TestLoadOIDCConfigCIProviders(t *testing.T) {
	github := pqcv1alpha1.OIDCIssuer{IssuerURL: "https://token.actions.githubusercontent.com", ClientID: "sigstore", Type: "ci-provider", CIProvider: "github-workflow"}
	tekton := pqcv1alpha1.OIDCIssuer{IssuerURL: "https://tekton.example", ClientID: "sigstore", Type: "ci-provider", CIProvider: "tekton"}
	tektonProvider := pqcv1alpha1.CIProvider{
		Name:                           "tekton",
		SubjectAlternativeNameTemplate: "{{ .url }}/{{ .pipeline }}",
		ExtensionTemplates:             map[string]string{"source-repository-uri": "{{ .url }}/{{ .repo }}", "build-trigger": "trigger"},
		DefaultTemplateValues:          map[string]string{"url": "https://tekton.example"},
	}
	metadata := func(c oidcConfig) map[string]map[string]any {
		t.Helper()
		var got struct {
			OIDCIssuers      map[string]map[string]any
			CIIssuerMetadata map[string]map[string]any
		}
		if err := json.Unmarshal([]byte(c.file), &got); err != nil {
			t.Fatal(err)
		}
		return got.CIIssuerMetadata
	}

	c, err := loadOIDCConfig("f", []pqcv1alpha1.OIDCIssuer{github, tekton}, []pqcv1alpha1.CIProvider{tektonProvider})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.file, `"CIProvider":"github-workflow"`) {
		t.Errorf("issuer lacks its provider: %s", c.file)
	}
	m := metadata(c)
	if len(m) != 2 {
		t.Errorf("metadata for %d providers, want the 2 named", len(m))
	}
	if san := m["github-workflow"]["SubjectAlternativeNameTemplate"]; san != "{{ .url }}/{{ .job_workflow_ref }}" {
		t.Errorf("built-in github-workflow SAN %v", san)
	}
	if exts := m["github-workflow"]["ExtensionTemplates"].(map[string]any); exts["GithubWorkflowSHA"] != nil || exts["SourceRepositoryURI"] == nil {
		t.Errorf("built-in github-workflow extensions %v", exts)
	}
	if exts := m["tekton"]["ExtensionTemplates"].(map[string]any); exts["SourceRepositoryURI"] != "{{ .url }}/{{ .repo }}" || exts["BuildTrigger"] != "trigger" {
		t.Errorf("tekton extensions %v", exts)
	}

	override := pqcv1alpha1.CIProvider{Name: "github-workflow", SubjectAlternativeNameTemplate: "{{ .sub }}"}
	c, err = loadOIDCConfig("f", []pqcv1alpha1.OIDCIssuer{github}, []pqcv1alpha1.CIProvider{override})
	if err != nil {
		t.Fatal(err)
	}
	if san := metadata(c)["github-workflow"]["SubjectAlternativeNameTemplate"]; san != "{{ .sub }}" {
		t.Errorf("ciProviders does not replace the built-in provider: %v", san)
	}

	if c, _ := loadOIDCConfig("f", []pqcv1alpha1.OIDCIssuer{{IssuerURL: "https://a.example", ClientID: "c", Type: "email"}}, []pqcv1alpha1.CIProvider{tektonProvider}); metadata(c) != nil {
		t.Errorf("metadata for providers no issuer names: %s", c.file)
	}

	badTemplate := tektonProvider
	badTemplate.ExtensionTemplates = map[string]string{"build-trigger": "{{ .trigger"}
	for name, c := range map[string]struct {
		providers []pqcv1alpha1.CIProvider
		want      string
	}{
		"unknown provider": {nil, "no CI provider tekton"},
		"bad template":     {[]pqcv1alpha1.CIProvider{badTemplate}, "extensionTemplates build-trigger"},
	} {
		_, err := loadOIDCConfig("spec.oidc.issuers", []pqcv1alpha1.OIDCIssuer{tekton}, c.providers)
		var blocked *blockedError
		if !errors.As(err, &blocked) || blocked.reason != "InvalidOIDCIssuer" || !strings.Contains(blocked.msg, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The built-in providers fill only extensions the operator knows Fulcio by.
func TestBuiltinCIProviders(t *testing.T) {
	known := map[string]bool{}
	for _, field := range fulcioExtensions {
		known[field] = true
	}
	if len(builtinCIProviders) != 7 {
		t.Errorf("%d built-in providers", len(builtinCIProviders))
	}
	for name, raw := range builtinCIProviders {
		var m ciIssuerMetadata
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.SubjectAlternativeNameTemplate == "" {
			t.Errorf("%s has no SAN template", name)
		}
		for field, tmpl := range m.ExtensionTemplates {
			if !known[field] {
				t.Errorf("%s fills unknown extension %s", name, field)
			}
			if err := checkTemplate(tmpl); err != nil {
				t.Errorf("%s %s: %v", name, field, err)
			}
		}
	}
}

// The CRD allows exactly the extension names the controller maps.
func TestCRDExtensionNames(t *testing.T) {
	crd, err := os.ReadFile("../../config/crd/bases/pqc.rhtas.redhat.com_securesignpqcs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rule := regexp.MustCompile(`self\.all\(k, k in \[([^\]]*)\]\)`).FindSubmatch(crd)
	if rule == nil {
		t.Fatal("no extensionTemplates rule in the CRD")
	}
	matches := regexp.MustCompile(`'([a-z-]+)'`).FindAllSubmatch(rule[1], -1)
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, string(m[1]))
	}
	if want := slices.Sorted(maps.Keys(fulcioExtensions)); !slices.Equal(slices.Sorted(slices.Values(names)), want) {
		t.Errorf("CRD extension names %v, controller %v", names, want)
	}
}
