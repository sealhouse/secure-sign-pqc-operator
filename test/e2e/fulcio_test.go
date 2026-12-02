//go:build e2e

package e2e

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/encoding/protojson"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/controller"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/pki"
)

const (
	// fulcioAudience is the client ID the instances' issuer expects.
	fulcioAudience = "trusted-artifact-signer"
	// discoveryBinding lets Fulcio, which has no service account token,
	// read the cluster issuer's discovery document and keys.
	discoveryBinding = "sealhouse-e2e-oidc-discovery"
	fulcioPort       = 5555
)

// oidIssuerV2 is Fulcio's certificate extension naming the token's issuer.
var oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}

// fulcioSpec is spec.fulcio enabled with the cluster's issuer.
func fulcioSpec() pqcv1alpha1.FulcioSpec {
	return pqcv1alpha1.FulcioSpec{Enabled: true, OIDCIssuers: []pqcv1alpha1.OIDCIssuer{clusterIssuer}}
}

// setupClusterIssuer returns the cluster's service account issuer, trusting
// the cluster CA, and lets unauthenticated clients, as Fulcio is, read its
// discovery document and keys.
func setupClusterIssuer(ctx context.Context) (pqcv1alpha1.OIDCIssuer, error) {
	raw, err := clientset.RESTClient().Get().AbsPath("/.well-known/openid-configuration").DoRaw(ctx)
	if err != nil {
		return pqcv1alpha1.OIDCIssuer{}, fmt.Errorf("service account issuer discovery: %w", err)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Issuer == "" {
		return pqcv1alpha1.OIDCIssuer{}, fmt.Errorf("discovery document %s: %v", raw, err)
	}
	var rootCA corev1.ConfigMap
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "kube-root-ca.crt"}, &rootCA); err != nil {
		return pqcv1alpha1.OIDCIssuer{}, err
	}
	crb := &rbacv1.ClusterRoleBinding{
		Name: discoveryBinding,
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     "system:service-account-issuer-discovery",
		},
		Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "system:unauthenticated"}},
	}
	if err := k8s.Create(ctx, crb); err != nil && !apierrors.IsAlreadyExists(err) {
		return pqcv1alpha1.OIDCIssuer{}, err
	}
	return pqcv1alpha1.OIDCIssuer{
		IssuerURL: doc.Issuer, ClientID: fulcioAudience, Type: "kubernetes", CACert: rootCA.Data["ca.crt"],
	}, nil
}

func removeIssuerAccess(ctx context.Context) error {
	crb := &rbacv1.ClusterRoleBinding{Name: discoveryBinding}
	return client.IgnoreNotFound(k8s.Delete(ctx, crb))
}

// TestFulcioSigningCertificate asks an instance's Fulcio for a certificate
// with a service account token and an ML-DSA CSR, and verifies the
// certificate against the instance's published trusted root.
func TestFulcioSigningCertificate(t *testing.T) {
	ctx := t.Context()
	const caAlgorithm, keyAlgorithm = pqcv1alpha1.MLDSA87, pqcv1alpha1.MLDSA44
	spec := fulcioSpec()
	spec.Signing.Algorithm = caAlgorithm
	// MicroShift has no cluster ingress domain to default the host from.
	spec.Ingress = pqcv1alpha1.IngressSpec{Enabled: true, Host: "e2e-fulcio." + namespace + ".example.test"}
	cr := &pqcv1alpha1.SecureSignPQC{
		Namespace: namespace, Name: "e2e-fulcio",
		Spec: pqcv1alpha1.SecureSignPQCSpec{
			Version: "2.0", Fulcio: spec,
			Rekor: pqcv1alpha1.RekorSpec{Enabled: new(false)},
		},
	}
	deleteInstance(t, cr)
	created := time.Now()
	if err := k8s.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteInstance(t, cr) })
	if err := poll(ctx, 5*time.Minute, func() (bool, error) {
		if err := k8s.Get(ctx, client.ObjectKeyFromObject(cr), cr); err != nil {
			return false, err
		}
		return cr.Status.ObservedGeneration == cr.Generation &&
			meta.IsStatusConditionTrue(cr.Status.Conditions, pqcv1alpha1.ConditionReady), nil
	}); err != nil {
		t.Fatalf("instance not Ready: %v; conditions %+v", err, cr.Status.Conditions)
	}
	t.Logf("instance Ready %s after creation; cluster issuer %s",
		time.Since(created).Round(time.Second), clusterIssuer.IssuerURL)
	service := controller.FulcioName(cr.Name)
	wantURL := fmt.Sprintf("http://%s.%s.svc:%d", service, namespace, fulcioPort)
	if cr.Status.Fulcio.URL != wantURL {
		t.Errorf("status.fulcio.url %q, want %s", cr.Status.Fulcio.URL, wantURL)
	}
	if !meta.IsStatusConditionTrue(cr.Status.Conditions, pqcv1alpha1.ConditionFulcioIngressReady) {
		condition := meta.FindStatusCondition(cr.Status.Conditions, pqcv1alpha1.ConditionFulcioIngressReady)
		t.Errorf("FulcioIngressReady not True: %+v", condition)
	}

	uid, err := sccUID(ctx, namespace)
	if err != nil {
		t.Fatal(err)
	}
	var d appsv1.Deployment
	if err := k8s.Get(ctx, client.ObjectKey{Namespace: namespace, Name: service}, &d); err != nil {
		t.Fatal(err)
	}
	for _, p := range runningPods(t, ctx, namespace, d.Spec.Selector.MatchLabels) {
		assertUID(t, p, uid)
	}

	sa := &corev1.ServiceAccount{Namespace: namespace, Name: "e2e-signer"}
	if err := k8s.Create(ctx, sa); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k8s.Delete(context.Background(), sa) })
	params, err := pki.Parameters(keyAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})

	token := serviceAccountToken(t, ctx, sa.Name, fulcioAudience)
	chain, err := requestSigningCert(ctx, service, token, csrPEM)
	if err != nil {
		logPods(t, ctx, namespace, d.Spec.Selector.MatchLabels)
		t.Fatal(err)
	}
	if len(chain) != 3 {
		t.Fatalf("chain has %d certificates, want leaf, intermediate and root", len(chain))
	}
	leaf := chain[0]
	if pub, ok := leaf.PublicKey.(*mldsa.PublicKey); !ok || !pub.Equal(key.PublicKey()) {
		t.Fatal("certificate is not for the CSR's key")
	}
	for _, c := range []struct {
		cert *x509.Certificate
		want pqcv1alpha1.Algorithm
	}{{leaf, keyAlgorithm}, {chain[1], caAlgorithm}, {chain[2], caAlgorithm}} {
		if got, err := pki.AlgorithmOf(c.cert.PublicKey); err != nil || got != c.want {
			t.Errorf("%s key is %s (%v), want %s", c.cert.Subject.CommonName, got, err, c.want)
		}
	}

	assertFulcioTrust(t, cr, leaf, chain[1])
	wantSAN := fmt.Sprintf("https://kubernetes.io/namespaces/%s/serviceaccounts/%s", namespace, sa.Name)
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != wantSAN {
		t.Errorf("certificate URIs %v, want %s", leaf.URIs, wantSAN)
	}
	if got := extensionString(t, leaf, oidIssuerV2); got != clusterIssuer.IssuerURL {
		t.Errorf("issuer extension %q, want %s", got, clusterIssuer.IssuerURL)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 30*time.Minute {
		t.Errorf("certificate valid for %s; Fulcio issues short-lived certificates", life)
	}

	// A token for another audience is refused.
	wrongAudienceToken := serviceAccountToken(t, ctx, sa.Name, "not-"+fulcioAudience)
	if _, err := requestSigningCert(ctx, service, wrongAudienceToken, csrPEM); err == nil {
		t.Error("certificate issued for a token with the wrong audience")
	}
}

// assertFulcioTrust verifies the leaf against the published trusted root and
// checks that Fulcio used the intermediate reported in status.
func assertFulcioTrust(t *testing.T, cr *pqcv1alpha1.SecureSignPQC, leaf, intermediate *x509.Certificate) {
	t.Helper()
	authorities, err := trustedFulcioCAs(t.Context(), cr)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(authorities, func(ca *prototrustroot.CertificateAuthority) bool {
		return ca.GetUri() == cr.Status.Fulcio.URL
	}) {
		t.Errorf("no trusted root entry names %s", cr.Status.Fulcio.URL)
	}
	if err := verifyAgainst(leaf, authorities); err != nil {
		t.Fatalf("verify against the trusted root: %v", err)
	}
	serial := intermediate.SerialNumber.Text(16)
	if active := activeFulcioIntermediate(cr); active == nil || active.SerialNumber != serial {
		t.Errorf("certificate issued by serial %s, status.fulcio.cas %+v", serial, cr.Status.Fulcio.CAs)
	}
}

// trustedFulcioCAs are the certificate authorities in cr's trusted root.
func trustedFulcioCAs(
	ctx context.Context, cr *pqcv1alpha1.SecureSignPQC,
) ([]*prototrustroot.CertificateAuthority, error) {
	var cm corev1.ConfigMap
	key := client.ObjectKey{Namespace: cr.Namespace, Name: controller.TrustedRootName(cr.Name)}
	if err := k8s.Get(ctx, key, &cm); err != nil {
		return nil, err
	}
	var tr prototrustroot.TrustedRoot
	if err := protojson.Unmarshal([]byte(cm.Data[controller.TrustedRootKey]), &tr); err != nil {
		return nil, err
	}
	return tr.GetCertificateAuthorities(), nil
}

// verifyAgainst verifies leaf for code signing, at its issuance, against
// any entry whose chain and validity period accept it.
func verifyAgainst(leaf *x509.Certificate, authorities []*prototrustroot.CertificateAuthority) error {
	at := leaf.NotBefore.Add(time.Second)
	var errs []error
	for _, ca := range authorities {
		if v := ca.GetValidFor(); v.GetStart().AsTime().After(at) || (v.GetEnd() != nil && v.GetEnd().AsTime().Before(at)) {
			continue
		}
		certs := ca.GetCertChain().GetCertificates()
		if len(certs) != 2 {
			errs = append(errs, fmt.Errorf("entry %s has %d certificates", ca.GetSubject().GetCommonName(), len(certs)))
			continue
		}
		inter, err := x509.ParseCertificate(certs[0].GetRawBytes())
		if err != nil {
			return err
		}
		root, err := x509.ParseCertificate(certs[1].GetRawBytes())
		if err != nil {
			return err
		}
		roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(root)
		intermediates.AddCert(inter)
		_, err = leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates, CurrentTime: at,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		})
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return fmt.Errorf("no certificate authority verifies it: %w", errors.Join(errs...))
}

// activeFulcioIntermediate is the newest Active Fulcio intermediate in
// status, or nil.
func activeFulcioIntermediate(cr *pqcv1alpha1.SecureSignPQC) *pqcv1alpha1.CAStatus {
	for i, k := range cr.Status.Fulcio.CAs {
		if k.Kind == pqcv1alpha1.CAIntermediate && k.Stage == pqcv1alpha1.KeyActive {
			return &cr.Status.Fulcio.CAs[i]
		}
	}
	return nil
}

func serviceAccountToken(t *testing.T, ctx context.Context, sa, audience string) string {
	t.Helper()
	tr, err := clientset.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, sa, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: ptr.To[int64](600)},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return tr.Status.Token
}

// requestSigningCert posts a CSR and token to Fulcio's v2 signingCert API
// through the API server's service proxy and returns the chain, leaf first.
func requestSigningCert(ctx context.Context, service, token string, csrPEM []byte) ([]*x509.Certificate, error) {
	body, err := json.Marshal(map[string]any{
		"credentials":               map[string]string{"oidcIdentityToken": token},
		"certificateSigningRequest": csrPEM, // bytes, base64 in JSON
	})
	if err != nil {
		return nil, err
	}
	res := clientset.CoreV1().RESTClient().Post().
		Namespace(namespace).Resource("services").Name(fmt.Sprintf("%s:%d", service, fulcioPort)).
		SubResource("proxy").Suffix("api/v2/signingCert").
		SetHeader("Content-Type", "application/json").
		Body(body).Do(ctx)
	raw, err := res.Raw()
	if err != nil {
		var code int
		res.StatusCode(&code)
		return nil, fmt.Errorf("signingCert: HTTP %d: %w: %s", code, err, raw)
	}
	var out struct {
		SignedCertificateDetachedSct struct {
			Chain struct {
				Certificates []string `json:"certificates"`
			} `json:"chain"`
		} `json:"signedCertificateDetachedSct"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("signingCert response %s: %w", raw, err)
	}
	var chain []*x509.Certificate
	for _, p := range out.SignedCertificateDetachedSct.Chain.Certificates {
		block, _ := pem.Decode([]byte(p))
		if block == nil {
			return nil, fmt.Errorf("signingCert response %s: no PEM certificate", raw)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("signingCert response %s: %w", raw, err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("signingCert response has no detached-SCT chain: %s", raw)
	}
	return chain, nil
}

func extensionString(t *testing.T, cert *x509.Certificate, oid asn1.ObjectIdentifier) string {
	t.Helper()
	i := slices.IndexFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oid) })
	if i < 0 {
		t.Errorf("certificate has no extension %s", oid)
		return ""
	}
	var s string
	if _, err := asn1.Unmarshal(cert.Extensions[i].Value, &s); err != nil {
		t.Errorf("extension %s: %v", oid, err)
	}
	return s
}
