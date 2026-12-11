package operator

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/controller"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/pki"
)

// newestFulcioIntermediate names the Fulcio intermediate Secret with the
// highest root, then intermediate, generation.
func newestFulcioIntermediate(ctx context.Context, ns string) (string, error) {
	var all corev1.SecretList
	if err := k8s.List(ctx, &all, client.InNamespace(ns), client.MatchingLabels{controller.LabelKeyRole: controller.RoleFulcioIntermediate}); err != nil {
		return "", err
	}
	newest, top := "", [2]int64{}
	for _, s := range all.Items {
		var key [2]int64
		for i, l := range []string{controller.LabelRootGeneration, controller.LabelIntermediateGeneration} {
			g, err := strconv.ParseInt(s.Labels[l], 10, 32)
			if err != nil {
				return "", fmt.Errorf("intermediate %s: %w", s.Name, err)
			}
			key[i] = g
		}
		if slices.Compare(key[:], top[:]) > 0 {
			newest, top = s.Name, key
		}
	}
	if newest == "" {
		return "", errors.New("no Fulcio intermediate Secret yet")
	}
	return newest, nil
}

// newestSigner names the signer Secret with the highest key generation,
// under the newest CA when a rotation issued one generation twice.
func newestSigner(ctx context.Context, ns string) (string, error) {
	var all corev1.SecretList
	if err := k8s.List(ctx, &all, client.InNamespace(ns), client.MatchingLabels{controller.LabelKeyRole: controller.RoleTSASigner}); err != nil {
		return "", err
	}
	newest, top := "", [3]int64{}
	for _, s := range all.Items {
		var key [3]int64
		for i, l := range []string{controller.LabelKeyGeneration, controller.LabelRootGeneration, controller.LabelIntermediateGeneration} {
			v, ok := s.Labels[l]
			if !ok && i > 0 {
				v = "1"
			}
			g, err := strconv.ParseInt(v, 10, 32)
			if err != nil {
				return "", fmt.Errorf("signer %s: %w", s.Name, err)
			}
			key[i] = g
		}
		if slices.Compare(key[:], top[:]) > 0 {
			newest, top = s.Name, key
		}
	}
	if newest == "" {
		return "", errors.New("no signer Secret yet")
	}
	return newest, nil
}

func signerSecret(t *testing.T, ns string, root, intermediate, generation int32) *corev1.Secret {
	t.Helper()
	return getSecret(t, ns, controller.TSASignerSecretName("demo", root, intermediate, generation))
}

func getSecret(t *testing.T, ns, name string) *corev1.Secret {
	t.Helper()
	var s corev1.Secret
	if err := k8s.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &s); err != nil {
		t.Fatal(err)
	}
	return &s
}

// decodeSigner checks a signer Secret against its intermediate's Secret.
func decodeSigner(t *testing.T, ns string, root, intermediate, generation int32) *pki.TSAChain {
	t.Helper()
	ca, err := pki.DecodeCA(caSecret(t, ns, root, intermediate).Data)
	if err != nil {
		t.Fatalf("CA secret: %v", err)
	}
	chain, err := pki.DecodeTSAChain(signerSecret(t, ns, root, intermediate, generation).Data, ca)
	if err != nil {
		t.Fatalf("signer secret %d-%d-%d: %v", root, intermediate, generation, err)
	}
	return chain
}

// keySecrets names the instance's TSA key Secrets.
func keySecrets(t *testing.T, ns string) []string {
	t.Helper()
	var all corev1.SecretList
	if err := k8s.List(context.Background(), &all, client.InNamespace(ns), client.MatchingLabels{controller.LabelInstance: "demo", controller.LabelName: "tsa"}); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(all.Items))
	for _, s := range all.Items {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	return names
}

func serial(c *x509.Certificate) string { return c.SerialNumber.Text(16) }

// activeIntermediate is the newest Active intermediate in status, or nil.
func activeIntermediate(cr *pqcv1alpha1.SecureSignPQC) *pqcv1alpha1.CAStatus {
	for i, k := range cr.Status.TSA.CAs {
		if k.Kind == pqcv1alpha1.CAIntermediate && k.Stage == pqcv1alpha1.KeyActive {
			return &cr.Status.TSA.CAs[i]
		}
	}
	return nil
}
