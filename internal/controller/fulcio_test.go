package controller

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/encoding/protojson"
	corev1 "k8s.io/api/core/v1"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	"k8s.io/utils/ptr"

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/pki"
)

func testFulcioInstance() *pqcv1alpha1.SecureSignPQC {
	cr := testInstance()
	cr.Spec.Fulcio = pqcv1alpha1.FulcioSpec{
		Enabled:  true,
		Replicas: ptr.To[int32](3),
		Signing:  pqcv1alpha1.CASigningSpec{Algorithm: pqcv1alpha1.MLDSA87},
		OIDCIssuers: []pqcv1alpha1.OIDCIssuer{
			{IssuerURL: "https://your-oidc-issuer-url", ClientID: "trusted-artifact-signer", Type: "email"},
			{IssuerURL: "https://kubernetes.default.svc", ClientID: "trusted-artifact-signer", Type: "kubernetes"},
		},
	}
	return cr
}

var testFulcioCA = map[string][]byte{pki.IntermediateKeyPEM: []byte("k"), pki.ChainPEM: []byte("c")}

func renderFulcio(t *testing.T, cr *pqcv1alpha1.SecureSignPQC, ca map[string][]byte, fips string) *appsv1ac.DeploymentApplyConfiguration {
	t.Helper()
	config, err := fulcioConfigData(cr)
	if err != nil {
		t.Fatal(err)
	}
	d, err := fulcioDeployment(cr, "fulcio@sha256:1", FulcioIntermediateSecretName(cr.Name, 1, 1), ca, config, fips)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFulcioDeploymentRestricted(t *testing.T) {
	d := renderFulcio(t, testFulcioInstance(), testFulcioCA, "auto")
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"runAsUser", "runAsGroup", "fsGroup", "supplementalGroups"} {
		if strings.Contains(string(raw), `"`+field+`"`) {
			t.Errorf("rendered Deployment sets %s", field)
		}
	}
	pod := d.Spec.Template.Spec
	if !ptr.Deref(pod.SecurityContext.RunAsNonRoot, false) || *pod.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Error("pod security context is not restricted")
	}
	if ptr.Deref(pod.AutomountServiceAccountToken, true) {
		t.Error("service account token mounted")
	}
	c := pod.Containers[0]
	if sc := c.SecurityContext; ptr.Deref(sc.AllowPrivilegeEscalation, true) || !ptr.Deref(sc.ReadOnlyRootFilesystem, false) ||
		!slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Error("container security context is not restricted")
	}
	if *c.Image != "fulcio@sha256:1" || *d.Spec.Replicas != 3 {
		t.Errorf("image %s replicas %d", *c.Image, *d.Spec.Replicas)
	}
}

// Fulcio runs the file CA on the instance's intermediate, issues ML-DSA
// certificates only, and has no CT log, which it refuses alongside PQC.
func TestFulcioDeploymentArgs(t *testing.T) {
	c := renderFulcio(t, testFulcioInstance(), testFulcioCA, "only").Spec.Template.Spec.Containers[0]
	for _, want := range []string{
		"serve", "--ca=fileca", "--experimental-enable-pqc", "--fileca-key-passwd=", "--fileca-watch=false",
		"--fileca-cert=" + fulcioCAPath + "/chain.pem", "--fileca-key=" + fulcioCAPath + "/key.pem",
		"--config-path=" + fulcioConfigPath + "/config.json", "--port=5555", "--grpc-port=5555",
	} {
		if !slices.Contains(c.Args, want) {
			t.Errorf("args missing %s: %v", want, c.Args)
		}
	}
	for _, a := range c.Args {
		if strings.HasPrefix(a, "--ct-log") || strings.HasPrefix(a, "--client-signing-algorithms") {
			t.Errorf("arg %s: Fulcio picks ML-DSA and no CT log itself under --experimental-enable-pqc", a)
		}
	}
	if len(c.Env) != 1 || *c.Env[0].Name != "GODEBUG" || *c.Env[0].Value != "fips140=only" {
		t.Errorf("env %v", c.Env)
	}
}

// The pods mount the intermediate's key and chain, the issuers, and the
// cluster CA where Fulcio looks for it; the root key stays out.
func TestFulcioDeploymentVolumes(t *testing.T) {
	pod := renderFulcio(t, testFulcioInstance(), testFulcioCA, "auto").Spec.Template.Spec
	got := map[string]string{}
	for _, v := range pod.Volumes {
		switch {
		case v.Secret != nil:
			var items []string
			for _, i := range v.Secret.Items {
				items = append(items, *i.Key+">"+*i.Path)
			}
			got[*v.Name] = "secret " + *v.Secret.SecretName + " " + strings.Join(items, ",")
		case v.ConfigMap != nil:
			got[*v.Name] = "configmap " + *v.ConfigMap.Name
			if *v.Name == "cluster-ca" && !ptr.Deref(v.ConfigMap.Optional, false) {
				t.Error("the cluster CA ConfigMap is required; a cluster without it would hold the pods")
			}
		case v.EmptyDir != nil:
			got[*v.Name] = "emptyDir"
		}
	}
	want := map[string]string{
		"ca":         "secret demo-fulcio-intermediate-1-1 intermediate-key.pem>key.pem,chain.pem>chain.pem",
		"config":     "configmap demo-fulcio-config",
		"cluster-ca": "configmap kube-root-ca.crt",
		"tmp":        "emptyDir",
	}
	if len(got) != len(want) {
		t.Errorf("volumes %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("volume %s is %q, want %q", k, got[k], v)
		}
	}
	for _, m := range pod.Containers[0].VolumeMounts {
		if *m.Name == "cluster-ca" && *m.MountPath != "/var/run/fulcio" {
			t.Errorf("cluster CA mounted at %s; Fulcio reads /var/run/fulcio/ca.crt", *m.MountPath)
		}
	}
}

func TestFulcioDeploymentRollsOnCAOrIssuerChange(t *testing.T) {
	hash := func(cr *pqcv1alpha1.SecureSignPQC, ca map[string][]byte) string {
		return renderFulcio(t, cr, ca, "auto").Spec.Template.Annotations[FulcioHashAnnotation]
	}
	base := hash(testFulcioInstance(), testFulcioCA)
	if base != hash(testFulcioInstance(), testFulcioCA) {
		t.Fatal("the same instance renders different pod templates")
	}
	if hash(testFulcioInstance(), map[string][]byte{pki.IntermediateKeyPEM: []byte("k2"), pki.ChainPEM: []byte("c")}) == base {
		t.Error("a new intermediate does not change the pod template")
	}
	cr := testFulcioInstance()
	cr.Spec.Fulcio.OIDCIssuers[0].ClientID = "other"
	if hash(cr, testFulcioCA) == base {
		t.Error("an issuer change does not change the pod template")
	}
	cr = testFulcioInstance()
	cr.Spec.Fulcio.Replicas = ptr.To[int32](1)
	if hash(cr, testFulcioCA) != base {
		t.Error("a replica change rolls the pods")
	}
}

// Unset pod options keep Fulcio's defaults; set ones replace them.
func TestFulcioPodOptions(t *testing.T) {
	res := renderFulcio(t, testFulcioInstance(), testFulcioCA, "auto").Spec.Template.Spec.Containers[0].Resources
	if (*res.Requests)[corev1.ResourceMemory] != fulcioResources.Requests[corev1.ResourceMemory] {
		t.Errorf("default requests %v", *res.Requests)
	}
	cr := testFulcioInstance()
	cr.Spec.Fulcio.NodeSelector = map[string]string{"pool": "fulcio"}
	pod := renderFulcio(t, cr, testFulcioCA, "auto").Spec.Template.Spec
	if pod.NodeSelector["pool"] != "fulcio" {
		t.Errorf("nodeSelector %v", pod.NodeSelector)
	}
}

func TestFulcioConfig(t *testing.T) {
	cr := testFulcioInstance()
	ca := testCA(t, caGen{1, 1}, time.Now(), time.Now(), true).target.ca
	cr.Spec.Fulcio.OIDCIssuers[1].CACert = string(ca.EncodeChain()[pki.RootPEM])
	data, err := fulcioConfigData(cr)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		OIDCIssuers map[string]map[string]string
	}
	if err := json.Unmarshal([]byte(data[fulcioConfigKey]), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.OIDCIssuers) != 2 {
		t.Fatalf("issuers %v", got.OIDCIssuers)
	}
	k := got.OIDCIssuers["https://kubernetes.default.svc"]
	if k["IssuerURL"] != "https://kubernetes.default.svc" || k["ClientID"] != "trusted-artifact-signer" || k["Type"] != "kubernetes" || k["CACert"] == "" {
		t.Errorf("kubernetes issuer %v", k)
	}
	if _, ok := got.OIDCIssuers["https://your-oidc-issuer-url"]["CACert"]; ok {
		t.Error("an issuer without caCert renders CACert")
	}

	// The issuers' order in the spec does not change the file.
	swapped := cr.DeepCopy()
	slices.Reverse(swapped.Spec.Fulcio.OIDCIssuers)
	if again, _ := fulcioConfigData(swapped); again[fulcioConfigKey] != data[fulcioConfigKey] {
		t.Errorf("issuer order changes the config:\n%s\n%s", data[fulcioConfigKey], again[fulcioConfigKey])
	}

	bad := testFulcioInstance()
	bad.Spec.Fulcio.OIDCIssuers[0].CACert = "not a certificate"
	if _, err := fulcioConfigData(bad); !isBlocked(err, "InvalidOIDCIssuer") {
		t.Errorf("unparsable caCert: got %v, want InvalidOIDCIssuer", err)
	}
}

func isBlocked(err error, reason string) bool {
	b, ok := err.(*blockedError)
	return ok && b.reason == reason
}

func TestFulcioService(t *testing.T) {
	s := fulcioService(testFulcioInstance())
	if len(s.Spec.Ports) != 1 || *s.Spec.Ports[0].Port != fulcioPort || *s.Spec.Ports[0].Name != "http" {
		t.Fatalf("ports %+v", s.Spec.Ports)
	}
	if got := FulcioURL(testFulcioInstance()); got != "http://demo-fulcio.ns.svc:5555" {
		t.Fatalf("url %s", got)
	}
	long := strings.Repeat("a", 59)
	if n := len(FulcioName(long)); n > 63 {
		t.Errorf("Fulcio Service name for a 59-character instance is %d characters", n)
	}
}

// Fulcio's intermediates go in the trusted root's certificate authorities,
// at Fulcio's URL, apart from the TSA's.
func TestFulcioTrustedRootEntries(t *testing.T) {
	now := time.Now()
	cr := testFulcioInstance()
	fulcio := testCA(t, caGen{1, 1}, now, now, true).target.ca
	tsa := testCA(t, caGen{1, 1}, now, now, true).target.ca
	raw, err := trustedRoot(cr, []rootPart{
		componentRecords{tsaCA, []chainRecord{{gen: caGen{1, 1}, chain: tsa}}},
		componentRecords{fulcioCA, []chainRecord{{gen: caGen{1, 1}, chain: fulcio}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tr prototrustroot.TrustedRoot
	if err := protojson.Unmarshal(raw, &tr); err != nil {
		t.Fatal(err)
	}
	cas := tr.GetCertificateAuthorities()
	if len(cas) != 1 || cas[0].GetUri() != FulcioURL(cr) || !listsIntermediate(fulcioCA, fulcio)(&tr) {
		t.Errorf("certificate authorities %v", cas)
	}
	if listsIntermediate(fulcioCA, tsa)(&tr) || !listsIntermediate(tsaCA, tsa)(&tr) || listsIntermediate(tsaCA, fulcio)(&tr) {
		t.Error("the TSA's and Fulcio's intermediates are mixed up")
	}
	if !slices.ContainsFunc(rootLoaders, func(l rootLoader) bool { return l.component == fulcioCA.name }) {
		t.Error("no trusted root loader for Fulcio")
	}
}

// The Fulcio intermediate Secret carries the chain Fulcio loads; the TSA's
// keeps its own form.
func TestFulcioIntermediateEncoding(t *testing.T) {
	ca := testCA(t, caGen{1, 1}, time.Now(), time.Now(), true).target.ca
	f, err := fulcioCA.encodeCA(ca)
	if err != nil {
		t.Fatal(err)
	}
	if len(f[pki.ChainPEM]) == 0 {
		t.Error("Fulcio intermediate Secret has no chain.pem")
	}
	ts, err := tsaCA.encodeCA(ca)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ts[pki.ChainPEM]; ok {
		t.Error("TSA intermediate Secret gained chain.pem")
	}
}

// An instance an earlier alpha enabled without issuers, which the CRD now
// refuses, gets no Fulcio and waits with a reason.
func TestFulcioWithoutIssuersWaits(t *testing.T) {
	cr := testFulcioInstance()
	cr.Spec.Fulcio.OIDCIssuers = nil
	r := &SecureSignPQCReconciler{}
	ro, checks, err := r.reconcileFulcio(t.Context(), cr, nil)
	if err != nil || ro.available || ro.reason != "NoOIDCIssuers" || checks != nil {
		t.Fatalf("got %+v %v %v, want a NoOIDCIssuers wait and nothing done", ro, checks, err)
	}
}
