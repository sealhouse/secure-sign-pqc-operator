package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/pki"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/versions"
)

const (
	fulcioAppName = "fulcio"
	// fulcioPort serves Fulcio's HTTP and gRPC APIs on one listener.
	fulcioPort       = 5555
	fulcioCAPath     = "/var/run/rhtas-pqc/fulcio"
	fulcioConfigPath = "/etc/fulcio-config"
	fulcioConfigKey  = "config.json"

	// FulcioHashAnnotation rolls the Fulcio pods when the intermediate or
	// the issuers change, and shows which a pod template uses.
	FulcioHashAnnotation = "pqc.rhtas.redhat.com/fulcio-hash"
)

// Labels on the Fulcio key Secrets and chain records.
const (
	RoleFulcioRoot         = "fulcio-root"
	RoleFulcioIntermediate = "fulcio-intermediate"
	RoleFulcioChain        = "fulcio-chain"
)

// FulcioName is the name of the Fulcio Deployment, Service and Ingress.
func FulcioName(instance string) string { return labelName(instance, "-fulcio") }

// FulcioConfigName is the ConfigMap holding Fulcio's issuer configuration.
func FulcioConfigName(instance string) string { return instance + "-fulcio-config" }

// FulcioRootSecretName is the Secret holding a Fulcio root CA key.
func FulcioRootSecretName(instance string, root int32) string {
	return fulcioCA.rootSecretName(instance, root)
}

// FulcioIntermediateSecretName is the Secret holding a Fulcio intermediate
// CA key, which signs Fulcio's certificates.
func FulcioIntermediateSecretName(instance string, root, intermediate int32) string {
	return fulcioCA.intermediateSecretName(instance, caGen{root, intermediate})
}

// FulcioChainName is the ConfigMap recording a Fulcio intermediate's public
// chain.
func FulcioChainName(instance string, root, intermediate int32) string {
	return fulcioCA.chainName(instance, caGen{root, intermediate})
}

var fulcioCA = caComponent{
	name:              fulcioAppName,
	component:         "certificate-authority",
	title:             "Fulcio",
	path:              "spec.fulcio.signing",
	eku:               pki.FulcioIntermediateEKU,
	roleRoot:          RoleFulcioRoot,
	roleIntermediate:  RoleFulcioIntermediate,
	roleChain:         RoleFulcioChain,
	rotationCondition: pqcv1alpha1.ConditionFulcioCARotation,
	// Certificates issued before old pods terminate stay valid for ten minutes.
	retirementGrace: 10*time.Minute + corev1.DefaultTerminationGracePeriodSeconds*time.Second,
	authorities: func(tr *prototrustroot.TrustedRoot) *[]*prototrustroot.CertificateAuthority {
		return &tr.CertificateAuthorities
	},
	url:    FulcioURL,
	encode: (*pki.CA).EncodeWithChain,
}

func fulcioSelector(cr *pqcv1alpha1.SecureSignPQC) map[string]string {
	return map[string]string{
		LabelName:     fulcioAppName,
		LabelInstance: cr.Name,
	}
}

func fulcioLabels(cr *pqcv1alpha1.SecureSignPQC) map[string]string {
	l := fulcioSelector(cr)
	l[LabelComponent] = fulcioCA.component
	l[LabelManagedBy] = ManagedBy
	l[labelVersion] = cr.Spec.Version
	return l
}

func fulcioConfigMap(cr *pqcv1alpha1.SecureSignPQC, oidc oidcConfig) *corev1ac.ConfigMapApplyConfiguration {
	return corev1ac.ConfigMap(FulcioConfigName(cr.Name), cr.Namespace).
		WithLabels(map[string]string{LabelName: fulcioAppName, LabelInstance: cr.Name, LabelManagedBy: ManagedBy}).
		WithOwnerReferences(ownerReference(cr)).
		WithData(map[string]string{fulcioConfigKey: oidc.file})
}

// fulcioHash identifies the intermediate and configuration a Fulcio pod
// template uses.
func fulcioHash(ca map[string][]byte, oidc oidcConfig) string {
	h := sha256.New()
	for _, k := range []string{pki.IntermediateKeyPEM, pki.ChainPEM} {
		h.Write([]byte(k))
		h.Write(ca[k])
	}
	h.Write([]byte(oidc.file))
	return hex.EncodeToString(h.Sum(nil))
}

// fulcioResources are the Fulcio container's requests and limits unless
// spec.fulcio.resources is set.
var fulcioResources = pqcv1alpha1.ResourceRequirements{
	Requests: corev1.ResourceList{
		corev1.ResourceCPU:    resourceQuantity("100m"),
		corev1.ResourceMemory: resourceQuantity("128Mi"),
	},
	Limits: corev1.ResourceList{
		corev1.ResourceMemory: resourceQuantity("512Mi"),
	},
}

// fulcioDeployment renders the Fulcio Deployment: the file CA on the target
// intermediate's Secret, ML-DSA only and with no CT log, as Fulcio's
// --experimental-enable-pqc requires, with HTTP and gRPC on fulcioPort.
func fulcioDeployment(cr *pqcv1alpha1.SecureSignPQC, image, caSecret string, ca map[string][]byte, oidc oidcConfig, fips string) (*appsv1ac.DeploymentApplyConfiguration, error) {
	labels := fulcioLabels(cr)
	args := []string{
		"serve",
		"--ca=fileca",
		"--fileca-cert=" + fulcioCAPath + "/" + pki.ChainPEM,
		"--fileca-key=" + fulcioCAPath + "/" + pki.KeyPEM,
		// The key is unencrypted PKCS #8, which takes no password, but
		// Fulcio requires the flag.
		"--fileca-key-passwd=",
		// A new intermediate rolls the pods instead.
		"--fileca-watch=false",
		"--experimental-enable-pqc",
		"--config-path=" + fulcioConfigPath + "/" + fulcioConfigKey,
		// Equal hosts and ports serve HTTP and gRPC on one listener; an
		// empty host listens on every address, IPv4 and IPv6.
		"--host=",
		"--grpc-host=",
		fmt.Sprintf("--port=%d", fulcioPort),
		fmt.Sprintf("--grpc-port=%d", fulcioPort),
		"--log_type=prod",
	}
	probe := func() *corev1ac.ProbeApplyConfiguration {
		return corev1ac.Probe().WithHTTPGet(corev1ac.HTTPGetAction().
			WithPath("/healthz").WithPort(intstr.FromString("http")))
	}
	container := corev1ac.Container().
		WithName("fulcio").
		WithImage(image).
		WithArgs(args...).
		WithPorts(corev1ac.ContainerPort().WithName("http").WithContainerPort(fulcioPort).WithProtocol(corev1.ProtocolTCP)).
		WithReadinessProbe(probe().WithPeriodSeconds(5)).
		WithLivenessProbe(probe().WithPeriodSeconds(20).WithFailureThreshold(3)).
		WithEnv(corev1ac.EnvVar().WithName("GODEBUG").WithValue("fips140="+fips)).
		WithSecurityContext(restrictedContainerSecurityContext()).
		WithVolumeMounts(
			corev1ac.VolumeMount().WithName("ca").WithMountPath(fulcioCAPath).WithReadOnly(true),
			corev1ac.VolumeMount().WithName("config").WithMountPath(fulcioConfigPath).WithReadOnly(true),
			corev1ac.VolumeMount().WithName("tmp").WithMountPath("/tmp"),
		)

	pod := corev1ac.PodSpec().
		WithAutomountServiceAccountToken(false).
		WithSecurityContext(restrictedPodSecurityContext()).
		WithVolumes(
			corev1ac.Volume().WithName("ca").WithSecret(corev1ac.SecretVolumeSource().
				WithSecretName(caSecret).
				WithItems(
					corev1ac.KeyToPath().WithKey(pki.IntermediateKeyPEM).WithPath(pki.KeyPEM),
					corev1ac.KeyToPath().WithKey(pki.ChainPEM).WithPath(pki.ChainPEM),
				)),
			corev1ac.Volume().WithName("config").WithConfigMap(corev1ac.ConfigMapVolumeSource().
				WithName(FulcioConfigName(cr.Name))),
			corev1ac.Volume().WithName("tmp").WithEmptyDir(corev1ac.EmptyDirVolumeSource()),
		)
	oidc.addToPod(pod)
	if err := applyPodOptions(pod, container, cr.Spec.Fulcio.PodOptions, fulcioResources); err != nil {
		return nil, err
	}
	pod.WithContainers(container)

	return appsv1ac.Deployment(FulcioName(cr.Name), cr.Namespace).
		WithLabels(labels).
		WithOwnerReferences(ownerReference(cr)).
		WithSpec(appsv1ac.DeploymentSpec().
			WithReplicas(ptr.Deref(cr.Spec.Fulcio.Replicas, 1)).
			WithSelector(metav1ac.LabelSelector().WithMatchLabels(fulcioSelector(cr))).
			WithTemplate(corev1ac.PodTemplateSpec().
				WithLabels(labels).
				WithAnnotations(map[string]string{FulcioHashAnnotation: fulcioHash(ca, oidc)}).
				WithSpec(pod))), nil
}

func fulcioService(cr *pqcv1alpha1.SecureSignPQC) *corev1ac.ServiceApplyConfiguration {
	return corev1ac.Service(FulcioName(cr.Name), cr.Namespace).
		WithLabels(fulcioLabels(cr)).
		WithOwnerReferences(ownerReference(cr)).
		WithSpec(corev1ac.ServiceSpec().
			WithType(corev1.ServiceTypeClusterIP).
			WithSelector(fulcioSelector(cr)).
			WithPorts(corev1ac.ServicePort().
				WithName("http").
				WithPort(fulcioPort).
				WithTargetPort(intstr.FromString("http")).
				WithProtocol(corev1.ProtocolTCP)))
}

// FulcioURL is the in-cluster base URL of an instance's Fulcio.
func FulcioURL(cr *pqcv1alpha1.SecureSignPQC) string {
	return fmt.Sprintf("http://%s.%s.svc:%d", FulcioName(cr.Name), cr.Namespace, fulcioPort)
}

// reconcileFulcio converges Fulcio and reports its rollout: available once
// every pod runs the requested version with the target intermediate and issuers.
func (r *SecureSignPQCReconciler) reconcileFulcio(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, profile *versions.Profile, ex *expiry) (rollout, error) {
	if len(cr.Spec.OIDC.Issuers) == 0 {
		// An instance an earlier alpha enabled without issuers waits for them.
		return rollout{reason: "NoOIDCIssuers", message: "spec.oidc.issuers is empty; add the issuers whose tokens Fulcio accepts"}, nil
	}
	image, err := profile.Image(versions.ImageFulcio)
	if err != nil {
		return rollout{}, err
	}
	fips, err := fipsMode(cr)
	if err != nil {
		return rollout{}, err
	}
	oidc, err := loadOIDCConfig("spec.oidc.issuers", cr.Spec.OIDC.Issuers, cr.Spec.OIDC.CIProviders)
	if err != nil {
		return rollout{}, err
	}
	st, err := r.ensureCA(ctx, cr, fulcioCA, cr.Spec.Fulcio.Signing)
	if err != nil {
		return rollout{}, err
	}
	target := st.target
	if err := pki.CheckFulcioChain(target.secret.Data, target.ca); err != nil {
		return rollout{}, invalidSecret(target.secret.Name, err)
	}
	checks, _ := caExpiryChecks(fulcioCA, st)
	defer func() { ex.add(checks...) }()
	records, err := r.ensureChainRecords(ctx, cr, fulcioCA, st)
	if err != nil {
		return rollout{}, err
	}
	// Clients must be able to verify a certificate before Fulcio issues it.
	if err := r.publishCARoot(ctx, cr, fulcioCA, records, target.ca); err != nil {
		return rollout{}, err
	}
	if err := r.Apply(ctx, fulcioConfigMap(cr, oidc), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return rollout{}, err
	}
	if err := r.Apply(ctx, fulcioService(cr), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return rollout{}, err
	}
	hash := fulcioHash(target.secret.Data, oidc)
	d, err := fulcioDeployment(cr, image, target.secret.Name, target.secret.Data, oidc, fips)
	if err != nil {
		return rollout{}, err
	}
	if err := r.Apply(ctx, d, client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		if apierrors.IsInvalid(err) {
			// The pod options are the only part of the template a user sets.
			return rollout{}, &blockedError{
				reason: reasonInvalidPodOptions,
				msg:    fmt.Sprintf("the Fulcio Deployment was refused; check spec.fulcio's resources and scheduling fields: %v", err),
			}
		}
		return rollout{}, err
	}
	// Read from the API server: deleting a key on a stale view would take it
	// from pods that still use it.
	var live appsv1.Deployment
	if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: FulcioName(cr.Name)}, &live); err != nil {
		return rollout{}, err
	}
	ro := deploymentRollout(&live, image)
	if live.Spec.Template.Annotations[FulcioHashAnnotation] != hash {
		ro.available = false
	}
	r.setRotation(cr, fulcioCA, st)

	if !ro.available || !st.rotating() {
		cr.Status.Fulcio.CAs = caStatus(records, target.gen, st.rotating() && !ro.available)
		return ro, nil
	}
	if err := r.retireAfterRollout(ctx, cr, fulcioCA, st, time.Now(), func(records []chainRecord) {
		cr.Status.Fulcio.CAs = caStatus(records, target.gen, false)
	}, nil); err != nil {
		return rollout{}, err
	}
	checks, _ = caExpiryChecks(fulcioCA, st)
	return ro, nil
}
