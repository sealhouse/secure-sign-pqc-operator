package v2_0

import (
	"testing"

	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/versions"
)

func TestProfileHasEveryImageItsCapabilitiesNeed(t *testing.T) {
	p, err := Profile()
	if err != nil {
		t.Fatal(err)
	}
	if !p.Has(versions.CapabilityTSA) {
		t.Fatal("2.0 must deploy the TSA")
	}
	if !p.Has(versions.CapabilityFulcio) {
		t.Fatal("2.0 must deploy Fulcio")
	}
	if !p.Has(versions.CapabilityRekor) {
		t.Fatal("2.0 must deploy the identity log")
	}
	for _, key := range []string{versions.ImageTSA, versions.ImageFulcio, versions.ImageRekor, versions.ImageNginx} {
		if _, err := p.Image(key); err != nil {
			t.Fatal(err)
		}
	}
}
