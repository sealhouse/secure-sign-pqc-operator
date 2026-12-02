package operator

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/encoding/protojson"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/controller"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/pki"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/versions"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/versions/supported"
)

func fulcioCAStages(cr *pqcv1alpha1.SecureSignPQC) string {
	parts := make([]string, 0, len(cr.Status.Fulcio.CAs))
	for _, k := range cr.Status.Fulcio.CAs {
		parts = append(parts, k.String())
	}
	return strings.Join(parts, ",")
}

// fulcioKeySecrets names the instance's Fulcio key Secrets.
func fulcioKeySecrets(t *testing.T, ns string) []string {
	t.Helper()
	var all corev1.SecretList
	if err := k8s.List(context.Background(), &all, client.InNamespace(ns),
		client.MatchingLabels{controller.LabelInstance: "demo", controller.LabelName: "fulcio"}); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(all.Items))
	for _, s := range all.Items {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	return names
}

// publishedFulcioCAs returns the serial numbers of the certificate
// authorities in the instance's trusted root, oldest first, with "-retired"
// after one whose validity has ended.
func publishedFulcioCAs(ctx context.Context, ns string) ([]string, error) {
	var cm corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.TrustedRootName("demo")}, &cm); err != nil {
		return nil, err
	}
	var tr prototrustroot.TrustedRoot
	if err := protojson.Unmarshal([]byte(cm.Data[controller.TrustedRootKey]), &tr); err != nil {
		return nil, err
	}
	var out []string
	for _, ca := range tr.GetCertificateAuthorities() {
		certs := ca.GetCertChain().GetCertificates()
		if len(certs) != 2 {
			return nil, fmt.Errorf("entry %s has %d certificates, want intermediate and root", ca.GetSubject().GetCommonName(), len(certs))
		}
		c, err := x509.ParseCertificate(certs[0].GetRawBytes())
		if err != nil {
			return nil, err
		}
		entry := c.SerialNumber.Text(16)
		if ca.GetValidFor().End != nil {
			entry += "-retired"
		}
		out = append(out, entry)
	}
	return out, nil
}

func fulcioIssuers(t *testing.T, ns string) map[string]map[string]string {
	t.Helper()
	var cm corev1.ConfigMap
	if err := k8s.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: controller.FulcioConfigName("demo")}, &cm); err != nil {
		t.Fatal(err)
	}
	var cfg struct{ OIDCIssuers map[string]map[string]string }
	if err := json.Unmarshal([]byte(cm.Data["config.json"]), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.OIDCIssuers
}

func fulcioDeployment(t *testing.T, ns string) *appsv1.Deployment {
	t.Helper()
	var d appsv1.Deployment
	if err := k8s.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: controller.FulcioName("demo")}, &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

// TestFulcioInstall runs an instance with only the RBAC the operator
// ships: Fulcio gets a root and an intermediate, which the trusted root
// lists before Fulcio runs on it, and its issuers, which roll the pods
// when they change.
func TestFulcioInstall(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	opns := createNamespace(t, "op")
	userCfg, _ := operatorUser(t, opns)
	startOperatorWith(t, userCfg, opns, nil)
	ns := createNamespace(t, "fulcio")
	cr := newInstance(ns)
	if err := k8s.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if s := cr.Spec.Fulcio; s.Signing.Algorithm != pqcv1alpha1.MLDSA65 || s.Signing.RootGeneration != 1 ||
		s.Signing.IntermediateGeneration != 1 || ptr.Deref(s.Replicas, 0) != 1 {
		t.Errorf("fulcio defaults %+v", s)
	}

	eventually(t, 30*time.Second, "Fulcio Deployment", func() error {
		return k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.FulcioName("demo")}, &appsv1.Deployment{})
	})
	d := fulcioDeployment(t, ns)
	profiles, _ := supported.Load()
	p, _ := profiles.Lookup("2.0")
	if want, _ := p.Image(versions.ImageFulcio); d.Spec.Template.Spec.Containers[0].Image != want {
		t.Errorf("image %s, want %s", d.Spec.Template.Spec.Containers[0].Image, want)
	}
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.FulcioName("demo")}, &corev1.Service{}); err != nil {
		t.Fatal(err)
	}
	if got, want := fulcioKeySecrets(t, ns), []string{"demo-fulcio-intermediate-1-1", "demo-fulcio-root-1"}; !slices.Equal(got, want) {
		t.Fatalf("Fulcio key Secrets %v, want %v", got, want)
	}
	inter := getSecret(t, ns, controller.FulcioIntermediateSecretName("demo", 1, 1))
	if len(inter.OwnerReferences) != 0 {
		t.Error("the Fulcio intermediate Secret has an owner; deleting the instance would delete it")
	}
	ca, err := pki.DecodeCA(inter.Data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.CheckFulcioChain(inter.Data, ca); err != nil {
		t.Fatal(err)
	}
	if published, err := publishedFulcioCAs(ctx, ns); err != nil || !slices.Equal(published, []string{serial(ca.Intermediate)}) {
		t.Fatalf("trusted root lists %v (%v) before Fulcio runs, want %s", published, err, serial(ca.Intermediate))
	}
	if iss := fulcioIssuers(t, ns)[testIssuer.IssuerURL]; iss["ClientID"] != "trusted-artifact-signer" || iss["Type"] != "email" {
		t.Fatalf("config issuers %v", fulcioIssuers(t, ns))
	}

	eventually(t, 10*time.Second, "FulcioReady False while rolling out", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionFulcioReady, metav1.ConditionFalse, "Progressing")
	})
	markAvailable(t, ns)
	eventually(t, 30*time.Second, "Ready", func() error {
		cr := getCR(t, ns)
		if err := conditionIs(cr, pqcv1alpha1.ConditionReady, metav1.ConditionTrue, "AllComponentsReady"); err != nil {
			return err
		}
		if err := conditionIs(cr, pqcv1alpha1.ConditionFulcioCARotation, metav1.ConditionFalse, "NoRotation"); err != nil {
			return err
		}
		if cr.Status.Fulcio.URL != "http://demo-fulcio."+ns+".svc:5555" {
			return fmt.Errorf("status.fulcio.url %q", cr.Status.Fulcio.URL)
		}
		if got := fulcioCAStages(cr); got != "Root 1-0 Active,Intermediate 1-1 Active" {
			return fmt.Errorf("fulcio cas %s", got)
		}
		return nil
	})

	// A changed issuer rolls the pods; Fulcio is not Ready until they run it.
	hash := d.Spec.Template.Annotations[controller.FulcioHashAnnotation]
	setSpec(t, ns, func(s *pqcv1alpha1.SecureSignPQCSpec) { s.Fulcio.OIDCIssuers[0].ClientID = "other" })
	eventually(t, 30*time.Second, "pod template rolled", func() error {
		if fulcioDeployment(t, ns).Spec.Template.Annotations[controller.FulcioHashAnnotation] == hash {
			return errors.New("hash unchanged")
		}
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionFulcioReady, metav1.ConditionFalse, "Progressing")
	})
	if got := fulcioIssuers(t, ns)[testIssuer.IssuerURL]["ClientID"]; got != "other" {
		t.Errorf("config ClientID %q after the change", got)
	}
	markAvailable(t, ns)
	eventually(t, 30*time.Second, "Ready after the roll", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionReady, metav1.ConditionTrue, "AllComponentsReady")
	})

	// A deleted issuer ConfigMap is put back.
	cm := &corev1.ConfigMap{}
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.FulcioConfigName("demo")}, cm); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Delete(ctx, cm); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "ConfigMap recreated", func() error {
		var again corev1.ConfigMap
		if err := k8s.Get(ctx, client.ObjectKeyFromObject(cm), &again); err != nil {
			return err
		}
		if again.UID == cm.UID {
			return errors.New("still the old ConfigMap")
		}
		return nil
	})
	if got := getSecret(t, ns, controller.FulcioIntermediateSecretName("demo", 1, 1)); got.UID != inter.UID {
		t.Fatal("Fulcio intermediate Secret replaced")
	}
}

// Raising spec.fulcio.signing.intermediateGeneration issues a new
// intermediate under the same root, lists it in the trusted root before
// Fulcio runs on it, and once every pod does deletes the old key and ends
// the old entry. The TSA is untouched.
func TestFulcioIntermediateRotation(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	startOperator(t, createNamespace(t, "op"), nil)
	ns := createNamespace(t, "fulciorotate")
	if err := k8s.Create(ctx, newInstance(ns)); err != nil {
		t.Fatal(err)
	}
	markAvailable(t, ns)
	eventually(t, 30*time.Second, "Ready", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionReady, metav1.ConditionTrue, "")
	})
	old, err := pki.DecodeCA(getSecret(t, ns, controller.FulcioIntermediateSecretName("demo", 1, 1)).Data)
	if err != nil {
		t.Fatal(err)
	}
	tsaKeys := keySecrets(t, ns)

	setSpec(t, ns, func(s *pqcv1alpha1.SecureSignPQCSpec) {
		s.Fulcio.Signing.Algorithm = pqcv1alpha1.MLDSA87
		s.Fulcio.Signing.IntermediateGeneration = 2
	})
	eventually(t, 30*time.Second, "intermediate 1-2 pending", func() error {
		cr := getCR(t, ns)
		if got := fulcioCAStages(cr); got != "Root 1-0 Active,Intermediate 1-2 Pending,Intermediate 1-1 Active" {
			return fmt.Errorf("fulcio cas %s", got)
		}
		return conditionIs(cr, pqcv1alpha1.ConditionFulcioCARotation, metav1.ConditionTrue, "RollingOut")
	})
	next, err := pki.DecodeCA(getSecret(t, ns, controller.FulcioIntermediateSecretName("demo", 1, 2)).Data)
	if err != nil {
		t.Fatal(err)
	}
	if !next.Root.Equal(old.Root) {
		t.Fatal("intermediate rotation changed the root")
	}
	if a, _ := pki.AlgorithmOf(next.Intermediate.PublicKey); a != pqcv1alpha1.MLDSA87 {
		t.Fatalf("intermediate 1-2 is %s, want ML-DSA-87", a)
	}
	if published, _ := publishedFulcioCAs(ctx, ns); !slices.Equal(published, []string{serial(old.Intermediate), serial(next.Intermediate)}) {
		t.Fatalf("trusted root lists %v while Fulcio rolls onto 1-2", published)
	}
	// The old key stays until every pod runs the new one.
	time.Sleep(2 * time.Second)
	getSecret(t, ns, controller.FulcioIntermediateSecretName("demo", 1, 1))

	markAvailable(t, ns)
	eventually(t, 30*time.Second, "intermediate 1-1 retired", func() error {
		cr := getCR(t, ns)
		if got := fulcioCAStages(cr); got != "Root 1-0 Active,Intermediate 1-2 Active,Intermediate 1-1 Retired" {
			return fmt.Errorf("fulcio cas %s", got)
		}
		if got, want := fulcioKeySecrets(t, ns), []string{"demo-fulcio-intermediate-1-2", "demo-fulcio-root-1"}; !slices.Equal(got, want) {
			return fmt.Errorf("Fulcio key Secrets %v", got)
		}
		if err := conditionIs(cr, pqcv1alpha1.ConditionFulcioCARotation, metav1.ConditionFalse, "NoRotation"); err != nil {
			return err
		}
		return conditionIs(cr, pqcv1alpha1.ConditionReady, metav1.ConditionTrue, "")
	})
	if published, _ := publishedFulcioCAs(ctx, ns); !slices.Equal(published, []string{serial(old.Intermediate) + "-retired", serial(next.Intermediate)}) {
		t.Fatalf("trusted root lists %v after the rotation", published)
	}
	if got := keySecrets(t, ns); !slices.Equal(got, tsaKeys) {
		t.Errorf("TSA key Secrets %v, want %v unchanged", got, tsaKeys)
	}
}

// A Fulcio CA that expires before every TSA certificate turns
// CertificatesExpiring True and names it.
func TestFulcioExpiryReported(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	startOperator(t, createNamespace(t, "op"), func(o *Options) {
		// Wider than the TSA signer's year, narrower than the intermediates'.
		o.Effective.ExpiryWarning = 2 * 365 * 24 * time.Hour
	})
	ns := createNamespace(t, "fulcioexpiry")
	// An intermediate issued four years ago under a fresh root has a year
	// left, less than the TSA signer's.
	root, err := pki.NewRoot(pqcv1alpha1.MLDSA65, "restored root", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	inter, err := root.IssueIntermediate(pqcv1alpha1.MLDSA65, "restored intermediate", pki.FulcioIntermediateEKU, time.Now().Add(-4*365*24*time.Hour-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	data, err := inter.EncodeWithChain()
	if err != nil {
		t.Fatal(err)
	}
	rootData, err := root.Encode()
	if err != nil {
		t.Fatal(err)
	}
	labels := func(role string, gen map[string]string) map[string]string {
		l := map[string]string{
			controller.LabelInstance: "demo", controller.LabelManagedBy: controller.ManagedBy,
			controller.LabelName: "fulcio", controller.LabelKeyRole: role,
		}
		for k, v := range gen {
			l[k] = v
		}
		return l
	}
	for _, s := range []*corev1.Secret{
		{Namespace: ns, Name: controller.FulcioRootSecretName("demo", 1), Data: rootData,
			Labels: labels(controller.RoleFulcioRoot, map[string]string{controller.LabelRootGeneration: "1"})},
		{Namespace: ns, Name: controller.FulcioIntermediateSecretName("demo", 1, 1), Data: data,
			Labels: labels(controller.RoleFulcioIntermediate, map[string]string{controller.LabelRootGeneration: "1", controller.LabelIntermediateGeneration: "1"})},
	} {
		if err := k8s.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := k8s.Create(ctx, newInstance(ns)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "CertificatesExpiring", func() error {
		cr := getCR(t, ns)
		if err := conditionIs(cr, pqcv1alpha1.ConditionCertificatesExpiring, metav1.ConditionTrue, "CAExpiring"); err != nil {
			return err
		}
		c := cr.Status.Conditions[slices.IndexFunc(cr.Status.Conditions, func(c metav1.Condition) bool {
			return c.Type == pqcv1alpha1.ConditionCertificatesExpiring
		})]
		if !strings.Contains(c.Message, "Fulcio intermediate CA 1-1") || !strings.Contains(c.Message, "spec.fulcio.signing.intermediateGeneration") {
			return fmt.Errorf("message %q", c.Message)
		}
		return nil
	})
}

// A Fulcio intermediate Secret without the chain Fulcio loads, as one
// restored from another source might be, degrades the instance rather than
// starting Fulcio on it.
func TestFulcioIntermediateWithoutChainDegrades(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	startOperator(t, createNamespace(t, "op"), nil)
	ns := createNamespace(t, "fulciochain")
	root, err := pki.NewRoot(pqcv1alpha1.MLDSA65, "restored root", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	inter, err := root.IssueIntermediate(pqcv1alpha1.MLDSA65, "restored intermediate", pki.FulcioIntermediateEKU, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := inter.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := k8s.Create(ctx, &corev1.Secret{
		Namespace: ns, Name: controller.FulcioIntermediateSecretName("demo", 1, 1), Data: data,
		Labels: map[string]string{
			controller.LabelInstance: "demo", controller.LabelManagedBy: controller.ManagedBy, controller.LabelName: "fulcio",
			controller.LabelKeyRole: controller.RoleFulcioIntermediate, controller.LabelRootGeneration: "1", controller.LabelIntermediateGeneration: "1",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := k8s.Create(ctx, newInstance(ns)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "Degraded InvalidSigner", func() error {
		return conditionIs(getCR(t, ns), pqcv1alpha1.ConditionDegraded, metav1.ConditionTrue, "InvalidSigner")
	})
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: ns, Name: controller.FulcioName("demo")}, &appsv1.Deployment{}); !apierrors.IsNotFound(err) {
		t.Fatalf("Fulcio Deployment on an intermediate without its chain: %v", err)
	}
}

func TestFulcioCRDValidation(t *testing.T) {
	freshEnv(t)
	ctx := context.Background()
	ns := createNamespace(t, "fulcio-crd")
	with := func(name string, edit func(*pqcv1alpha1.FulcioSpec)) *pqcv1alpha1.SecureSignPQC {
		cr := newInstance(ns)
		cr.Name = name
		edit(&cr.Spec.Fulcio)
		return cr
	}
	for _, bad := range []*pqcv1alpha1.SecureSignPQC{
		with("no-issuers", func(f *pqcv1alpha1.FulcioSpec) { f.OIDCIssuers = nil }),
		with("http-issuer", func(f *pqcv1alpha1.FulcioSpec) { f.OIDCIssuers[0].IssuerURL = "http://your-oidc-issuer-url" }),
		with("no-client-id", func(f *pqcv1alpha1.FulcioSpec) { f.OIDCIssuers[0].ClientID = "" }),
		with("unknown-type", func(f *pqcv1alpha1.FulcioSpec) { f.OIDCIssuers[0].Type = "spiffe" }),
		with("duplicate", func(f *pqcv1alpha1.FulcioSpec) { f.OIDCIssuers = append(f.OIDCIssuers, testIssuer) }),
		with("zero-replicas", func(f *pqcv1alpha1.FulcioSpec) { f.Replicas = ptr.To[int32](0) }),
		with("signer-acceptance", func(f *pqcv1alpha1.FulcioSpec) {
			f.Signing.AcceptWeakerAlgorithm = &pqcv1alpha1.WeakerAlgorithmAcceptance{Algorithm: pqcv1alpha1.MLDSA44, SignerGeneration: 2}
		}),
	} {
		if err := k8s.Create(ctx, bad); !apierrors.IsInvalid(err) {
			t.Errorf("%s: got %v, want Invalid", bad.Name, err)
		}
	}
	// Fulcio may stay off without issuers.
	if err := k8s.Create(ctx, with("off", func(f *pqcv1alpha1.FulcioSpec) { *f = pqcv1alpha1.FulcioSpec{} })); err != nil {
		t.Errorf("spec.fulcio off without issuers: %v", err)
	}

	cr := newInstance(ns)
	if err := k8s.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*pqcv1alpha1.FulcioSpec){
		"empty the issuers": func(f *pqcv1alpha1.FulcioSpec) { f.OIDCIssuers = nil },
		"weaker unaccepted": func(f *pqcv1alpha1.FulcioSpec) {
			f.Signing.Algorithm = pqcv1alpha1.MLDSA44
			f.Signing.IntermediateGeneration = 2
		},
		"accepted other cycle": func(f *pqcv1alpha1.FulcioSpec) {
			f.Signing.Algorithm = pqcv1alpha1.MLDSA44
			f.Signing.AcceptWeakerAlgorithm = &pqcv1alpha1.WeakerAlgorithmAcceptance{Algorithm: pqcv1alpha1.MLDSA44, IntermediateGeneration: 3}
		},
	} {
		c := getCR(t, ns)
		edit(&c.Spec.Fulcio)
		if err := k8s.Update(ctx, c); !apierrors.IsInvalid(err) {
			t.Errorf("%s: got %v, want Invalid", name, err)
		}
	}
	c := getCR(t, ns)
	c.Spec.Fulcio.Signing.Algorithm = pqcv1alpha1.MLDSA44
	c.Spec.Fulcio.Signing.IntermediateGeneration = 2
	c.Spec.Fulcio.Signing.AcceptWeakerAlgorithm = &pqcv1alpha1.WeakerAlgorithmAcceptance{Algorithm: pqcv1alpha1.MLDSA44, IntermediateGeneration: 2}
	if err := k8s.Update(ctx, c); err != nil {
		t.Fatalf("accepted weaker intermediate: %v", err)
	}
	c = getCR(t, ns)
	c.Spec.Fulcio.Signing.IntermediateGeneration = 1
	if err := k8s.Update(ctx, c); !apierrors.IsInvalid(err) {
		t.Errorf("lower intermediateGeneration: got %v, want Invalid", err)
	}
}
