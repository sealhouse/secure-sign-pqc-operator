/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Algorithm is an ML-DSA parameter set from FIPS 204.
// +kubebuilder:validation:Enum=ML-DSA-44;ML-DSA-65;ML-DSA-87
type Algorithm string

const (
	MLDSA44 Algorithm = "ML-DSA-44"
	MLDSA65 Algorithm = "ML-DSA-65"
	MLDSA87 Algorithm = "ML-DSA-87"
)

// SecureSignPQCSpec defines the desired state of SecureSignPQC.
type SecureSignPQCSpec struct {
	// version is the product version this instance runs.
	// +kubebuilder:validation:Enum="2.0"
	// +kubebuilder:validation:MaxLength=16
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="version may only stay the same or move to the next supported version"
	// +required
	Version string `json:"version"`

	// fulcio configures certificate signing: Fulcio and the timestamp
	// authority that dates the signatures its short-lived certificates make.
	// +kubebuilder:default={}
	// +optional
	Fulcio FulcioSpec `json:"fulcio,omitzero"`

	// tsa configures the RFC 3161 timestamp authority, which runs only while
	// spec.fulcio is enabled.
	// +kubebuilder:default={}
	// +optional
	TSA TSASpec `json:"tsa,omitzero"`

	// rekor configures the Rekor identity log, which records signing
	// events. It is on unless disabled.
	// +kubebuilder:default={}
	// +optional
	Rekor RekorSpec `json:"rekor,omitzero"`
}

// RekorSpec configures the Rekor identity log.
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.enabled) || !oldSelf.enabled || (has(self.enabled) && self.enabled)",message="rekor cannot be disabled"
type RekorSpec struct {
	// enabled deploys the identity log. It may be turned off only when the
	// instance is created.
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// shard selects the shard that accepts entries. Raising it starts a new
	// shard; the one before it freezes, serving reads only, once the new
	// one accepts entries. A raise during a rotation waits for it to finish.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:XValidation:rule="self >= oldSelf",message="shard may not decrease"
	// +optional
	Shard int32 `json:"shard,omitempty"`

	// storage is the volume each log shard keeps its entries on.
	// +kubebuilder:default={}
	// +optional
	Storage RekorStorage `json:"storage,omitzero"`

	// ingress exposes the identity log outside the cluster: one host takes
	// entries for the shard that accepts them, and each shard serves its
	// checkpoint and tiles on its own host, its origin. A shard created
	// before ingress was enabled keeps its in-cluster origin and gets no
	// host of its own; the next shard does.
	// +kubebuilder:default={}
	// +optional
	Ingress RekorIngressSpec `json:"ingress,omitzero"`

	PodOptions `json:",inline"`
}

// RekorIngressSpec is the identity log's Ingresses. Their hosts are under
// domain: host, if set, replaces only the one that takes entries. Off
// OpenShift, domain and tlsSecretName are required, the certificate
// covering every host, such as *.<domain>: a shard's URL is fixed in the
// trusted root when the shard is created. IngressSpec's rules apply.
type RekorIngressSpec struct {
	IngressSpec `json:",inline"`

	// domain is the domain of the log's hosts: <name>-rekor-<namespace>
	// takes entries, and <name>-rekor-<shard>-<namespace> serves a shard.
	// Without one, OpenShift uses its cluster ingress domain. A change
	// moves the host that takes entries and applies to shards created
	// after it.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$`
	// +optional
	Domain string `json:"domain,omitempty"`
}

// IsEnabled reports whether the identity log is deployed: unset is on.
func (s RekorSpec) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// RekorStorage is a log shard's PersistentVolumeClaim.
// +kubebuilder:validation:XValidation:rule="has(self.storageClassName) == has(oldSelf.storageClassName) && (!has(self.storageClassName) || self.storageClassName == oldSelf.storageClassName)",message="storageClassName cannot be changed"
type RekorStorage struct {
	// size is the volume's requested capacity. It may be raised where the
	// storage class allows volume expansion, and never lowered.
	// +kubebuilder:default="5Gi"
	// +optional
	Size *resource.Quantity `json:"size,omitempty"`

	// storageClassName is the volume's StorageClass; without one the
	// cluster's default is used. It cannot be changed.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	StorageClassName string `json:"storageClassName,omitempty"`
}

// FulcioSpec configures certificate signing: the Fulcio certificate
// authority, which issues short-lived ML-DSA code-signing certificates to
// holders of a token from one of oidcIssuers.
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.enabled) || !oldSelf.enabled || (has(self.enabled) && self.enabled)",message="fulcio cannot be disabled"
// +kubebuilder:validation:XValidation:rule="!has(self.enabled) || !self.enabled || (has(self.oidcIssuers) && size(self.oidcIssuers) > 0)",message="oidcIssuers must list at least one issuer while fulcio is enabled"
type FulcioSpec struct {
	// enabled deploys Fulcio and the timestamp authority. It cannot be
	// turned off again.
	// +optional
	Enabled bool `json:"enabled,omitempty"`

	// replicas is the number of Fulcio pods.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// signing configures Fulcio's root and intermediate CAs. The
	// intermediate signs the certificates Fulcio issues.
	// +kubebuilder:default={algorithm: "ML-DSA-65", intermediateGeneration: 1, rootGeneration: 1}
	// +optional
	Signing CASigningSpec `json:"signing,omitzero"`

	// oidcIssuers are the OIDC issuers whose tokens Fulcio accepts. At
	// least one is required while fulcio is enabled.
	// +listType=map
	// +listMapKey=issuerURL
	// +kubebuilder:validation:MaxItems=32
	// +optional
	OIDCIssuers []OIDCIssuer `json:"oidcIssuers,omitempty"`

	// ingress exposes Fulcio's HTTP API outside the cluster.
	// +kubebuilder:default={}
	// +optional
	Ingress IngressSpec `json:"ingress,omitzero"`

	PodOptions `json:",inline"`
}

// CASigningSpec configures a component whose intermediate CA signs
// directly, with no signing key of its own below it.
// +kubebuilder:validation:XValidation:rule="{'ML-DSA-44': 1, 'ML-DSA-65': 2, 'ML-DSA-87': 3}[self.algorithm] >= {'ML-DSA-44': 1, 'ML-DSA-65': 2, 'ML-DSA-87': 3}[oldSelf.algorithm] || (self.?acceptWeakerAlgorithm.algorithm == optional.of(self.algorithm) && (self.?acceptWeakerAlgorithm.?intermediateGeneration == optional.of([self.intermediateGeneration, oldSelf.intermediateGeneration + 1].max()) || self.?acceptWeakerAlgorithm.?rootGeneration == optional.of([self.rootGeneration, oldSelf.rootGeneration + 1].max())))",message="algorithm is weaker than before: set acceptWeakerAlgorithm to this algorithm and the generation that will use it"
// +kubebuilder:validation:XValidation:rule="!has(self.acceptWeakerAlgorithm) || !has(self.acceptWeakerAlgorithm.signerGeneration)",message="acceptWeakerAlgorithm names an intermediateGeneration or rootGeneration here: there is no signer generation"
type CASigningSpec struct {
	// algorithm is the ML-DSA parameter set for the next CA the operator
	// creates for this component.
	// +kubebuilder:default=ML-DSA-65
	// +optional
	Algorithm Algorithm `json:"algorithm,omitempty"`

	// intermediateGeneration selects the intermediate CA. Raising it issues
	// a new intermediate under the current root.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:XValidation:rule="self >= oldSelf",message="intermediateGeneration may not decrease"
	// +optional
	IntermediateGeneration int32 `json:"intermediateGeneration,omitempty"`

	// rootGeneration selects the root CA. Raising it issues a new root and
	// a new intermediate under it.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:XValidation:rule="self >= oldSelf",message="rootGeneration may not decrease"
	// +optional
	RootGeneration int32 `json:"rootGeneration,omitempty"`

	// acceptWeakerAlgorithm acknowledges one move to a weaker parameter
	// set: the named algorithm, for the CA of the named generation only.
	// +optional
	AcceptWeakerAlgorithm *WeakerAlgorithmAcceptance `json:"acceptWeakerAlgorithm,omitempty"`
}

// SigningSpec is s as the SigningSpec of a component with no signers.
func (s CASigningSpec) SigningSpec() SigningSpec {
	return SigningSpec{
		Algorithm: s.Algorithm, IntermediateGeneration: s.IntermediateGeneration,
		RootGeneration: s.RootGeneration, AcceptWeakerAlgorithm: s.AcceptWeakerAlgorithm,
	}
}

// OIDCIssuerType is how Fulcio maps an issuer's tokens to certificate
// identities.
// +kubebuilder:validation:Enum=email;kubernetes;github-workflow;gitlab-pipeline;buildkite-job;codefresh-workflow;chainguard-identity
type OIDCIssuerType string

// OIDCIssuer is an OIDC issuer Fulcio accepts tokens from.
type OIDCIssuer struct {
	// issuerURL is the issuer, as in the tokens' iss claim.
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:Pattern=`^https://[^\s]+$`
	// +required
	IssuerURL string `json:"issuerURL"`

	// clientID is the audience the tokens must carry.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +required
	ClientID string `json:"clientID"`

	// type is how a token becomes the certificate's identity: email uses
	// the email claim, kubernetes the service account, and the CI types
	// their workflow claims.
	// +required
	Type OIDCIssuerType `json:"type"`

	// caCert is a PEM bundle Fulcio trusts for the issuer's discovery and
	// keys endpoints, in addition to the system roots.
	// +kubebuilder:validation:MaxLength=65536
	// +optional
	CACert string `json:"caCert,omitempty"`
}

// SigningSpec configures a component's CA and signing keys.
// +kubebuilder:validation:XValidation:rule="{'ML-DSA-44': 1, 'ML-DSA-65': 2, 'ML-DSA-87': 3}[self.algorithm] >= {'ML-DSA-44': 1, 'ML-DSA-65': 2, 'ML-DSA-87': 3}[oldSelf.algorithm] || (self.?acceptWeakerAlgorithm.algorithm == optional.of(self.algorithm) && (self.?acceptWeakerAlgorithm.?signerGeneration == optional.of([self.signerGeneration, oldSelf.signerGeneration + 1].max()) || self.?acceptWeakerAlgorithm.?intermediateGeneration == optional.of([self.intermediateGeneration, oldSelf.intermediateGeneration + 1].max()) || self.?acceptWeakerAlgorithm.?rootGeneration == optional.of([self.rootGeneration, oldSelf.rootGeneration + 1].max())))",message="algorithm is weaker than before: set acceptWeakerAlgorithm to this algorithm and the generation that will use it"
type SigningSpec struct {
	// algorithm is the ML-DSA parameter set for the next key the operator
	// creates for this component.
	// +kubebuilder:default=ML-DSA-65
	// +optional
	Algorithm Algorithm `json:"algorithm,omitempty"`

	// signerGeneration selects the signing key. Raising it issues a new one.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:XValidation:rule="self >= oldSelf",message="signerGeneration may not decrease"
	// +optional
	SignerGeneration int32 `json:"signerGeneration,omitempty"`

	// intermediateGeneration selects the intermediate CA. Raising it issues
	// a new intermediate under the current root.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:XValidation:rule="self >= oldSelf",message="intermediateGeneration may not decrease"
	// +optional
	IntermediateGeneration int32 `json:"intermediateGeneration,omitempty"`

	// rootGeneration selects the root CA. Raising it issues a new root and
	// a new intermediate under it.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:XValidation:rule="self >= oldSelf",message="rootGeneration may not decrease"
	// +optional
	RootGeneration int32 `json:"rootGeneration,omitempty"`

	// acceptWeakerAlgorithm acknowledges one move to a weaker parameter
	// set: the named algorithm, for the keys of the named generation only.
	// +optional
	AcceptWeakerAlgorithm *WeakerAlgorithmAcceptance `json:"acceptWeakerAlgorithm,omitempty"`
}

// WeakerAlgorithmAcceptance accepts a weaker parameter set for the keys of
// one generation: a signer, or the CA a rotation issues with its signer.
// +kubebuilder:validation:XValidation:rule="has(self.signerGeneration) || has(self.intermediateGeneration) || has(self.rootGeneration)",message="name the signerGeneration, intermediateGeneration or rootGeneration that may use the weaker algorithm"
type WeakerAlgorithmAcceptance struct {
	// algorithm is the weaker parameter set accepted.
	// +required
	Algorithm Algorithm `json:"algorithm"`

	// signerGeneration is the signer generation that may use it.
	// +kubebuilder:validation:Minimum=1
	// +optional
	SignerGeneration int32 `json:"signerGeneration,omitempty"`

	// intermediateGeneration is the intermediate CA rotation that may use
	// it, for the intermediate and the signer issued from it.
	// +kubebuilder:validation:Minimum=1
	// +optional
	IntermediateGeneration int32 `json:"intermediateGeneration,omitempty"`

	// rootGeneration is the root CA rotation that may use it, for the root,
	// its intermediate and the signer issued from them.
	// +kubebuilder:validation:Minimum=1
	// +optional
	RootGeneration int32 `json:"rootGeneration,omitempty"`
}

// TSASpec configures the timestamp authority.
type TSASpec struct {
	// replicas is the number of timestamp-server pods.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// signing configures the TSA's CA and signing keys.
	// +kubebuilder:default={algorithm: "ML-DSA-65", signerGeneration: 1, intermediateGeneration: 1, rootGeneration: 1}
	// +optional
	Signing SigningSpec `json:"signing,omitzero"`

	// ingress exposes the timestamp authority outside the cluster.
	// +kubebuilder:default={}
	// +optional
	Ingress IngressSpec `json:"ingress,omitzero"`

	PodOptions `json:",inline"`
}

// PodOptions are the settings a user may give a component's pods. Each is
// about what the pods may use or where they run, never what they run or
// mount.
type PodOptions struct {
	// resources are the component container's requests and limits. Set,
	// they replace the operator's defaults as a whole.
	// +optional
	Resources *ResourceRequirements `json:"resources,omitempty"`

	// nodeSelector limits the pods to nodes with these labels.
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// tolerations let the pods run on nodes with matching taints.
	// +listType=atomic
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// affinity constrains the nodes the pods run on and their placement
	// relative to other pods.
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`

	// topologySpreadConstraints spread the pods across topology domains.
	// +listType=atomic
	// +optional
	TopologySpreadConstraints []corev1.TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`

	// priorityClassName is the pods' PriorityClass.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`
}

// ResourceRequirements are a container's compute resource requests and
// limits.
type ResourceRequirements struct {
	// requests are the resources the container is scheduled with.
	// +optional
	Requests corev1.ResourceList `json:"requests,omitempty"`

	// limits are the most the container may use.
	// +optional
	Limits corev1.ResourceList `json:"limits,omitempty"`
}

// IngressSpec configures an Ingress for a service. On OpenShift the
// platform derives a Route from it with edge TLS termination.
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.enabled) || !oldSelf.enabled || (has(self.enabled) && self.enabled)",message="ingress cannot be disabled"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.labels) || (has(self.labels) && self.labels == oldSelf.labels)",message="ingress labels cannot be changed"
type IngressSpec struct {
	// enabled creates the Ingress. It cannot be turned off again.
	// +optional
	Enabled bool `json:"enabled,omitempty"`

	// host is the Ingress hostname. Without one, OpenShift uses
	// <name>-<namespace>.<cluster ingress domain>; elsewhere it is required.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$`
	// +optional
	Host string `json:"host,omitempty"`

	// labels are added to the Ingress, for example to select an ingress
	// controller or router shard. They cannot be changed once set.
	// +kubebuilder:validation:MaxProperties=32
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// tlsSecretName is a kubernetes.io/tls Secret in the instance's
	// namespace whose certificate covers the Ingress's hosts. Without one,
	// OpenShift serves the router's default certificate and elsewhere the
	// Ingress serves plain HTTP.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	TLSSecretName string `json:"tlsSecretName,omitempty"`
}

// KeyStage is where a signing key is in its life.
// +kubebuilder:validation:Enum=Pending;Active;Retired
type KeyStage string

const (
	// KeyPending is a key that exists but is not yet used by every pod.
	KeyPending KeyStage = "Pending"
	// KeyActive is a key in use.
	KeyActive KeyStage = "Active"
	// KeyRetired is a key no longer in use whose private key is deleted.
	KeyRetired KeyStage = "Retired"
)

// CertificateStatus describes the certificate of a key or CA.
type CertificateStatus struct {
	// algorithm is the key's ML-DSA parameter set.
	// +required
	Algorithm Algorithm `json:"algorithm"`

	// serialNumber is the hex serial number of the certificate.
	// +kubebuilder:validation:MaxLength=64
	// +required
	SerialNumber string `json:"serialNumber"`

	// issuerSerialNumber is the hex serial number of the CA certificate that
	// signed it; a root has none.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	IssuerSerialNumber string `json:"issuerSerialNumber,omitempty"`

	// notBefore and notAfter are the certificate's validity period.
	// +required
	NotBefore metav1.Time `json:"notBefore"`
	// +required
	NotAfter metav1.Time `json:"notAfter"`

	// stage is Pending, Active or Retired.
	// +required
	Stage KeyStage `json:"stage"`

	// retiredAt is when it stopped being used. A retired signer's private
	// key is deleted; a retired CA stays in the trusted root with this
	// validity end.
	// +optional
	RetiredAt *metav1.Time `json:"retiredAt,omitempty"`
}

// KeyStatus describes one signing key.
type KeyStatus struct {
	// generation is the key's signerGeneration.
	// +required
	Generation int32 `json:"generation"`

	CertificateStatus `json:",inline"`
}

// CAKind is a root or an intermediate CA.
// +kubebuilder:validation:Enum=Root;Intermediate
type CAKind string

const (
	CARoot         CAKind = "Root"
	CAIntermediate CAKind = "Intermediate"
)

// CAStatus describes one root or intermediate CA.
type CAStatus struct {
	// kind is Root or Intermediate.
	// +required
	Kind CAKind `json:"kind"`

	// rootGeneration is the CA's root generation.
	// +required
	RootGeneration int32 `json:"rootGeneration"`

	// intermediateGeneration is an intermediate's generation.
	// +optional
	IntermediateGeneration int32 `json:"intermediateGeneration,omitempty"`

	CertificateStatus `json:",inline"`
}

// String is "<kind> <root>-<intermediate> <stage>", with intermediate 0 for
// a root.
func (s CAStatus) String() string {
	return fmt.Sprintf("%s %d-%d %s", s.Kind, s.RootGeneration, s.IntermediateGeneration, s.Stage)
}

// TSAStatus reports the timestamp authority's endpoints and keys.
type TSAStatus struct {
	// url is the in-cluster base URL of the timestamp authority.
	// +optional
	URL string `json:"url,omitempty"`

	// externalURL is its base URL through its Ingress, when
	// spec.tsa.ingress is enabled.
	// +optional
	ExternalURL string `json:"externalURL,omitempty"`

	// cas are the roots and intermediates, newest first, including retired
	// ones that are still in the trusted root.
	// +listType=atomic
	// +optional
	CAs []CAStatus `json:"cas,omitempty"`

	// signers are the signing keys, newest first: the current generation,
	// any older key still in use, then retired keys.
	// +listType=atomic
	// +optional
	Signers []KeyStatus `json:"signers,omitempty"`
}

// FulcioStatus reports the Fulcio certificate authority's endpoints and
// CAs.
type FulcioStatus struct {
	// url is the in-cluster base URL of Fulcio's HTTP and gRPC API.
	// +optional
	URL string `json:"url,omitempty"`

	// externalURL is its base URL through its Ingress, when
	// spec.fulcio.ingress is enabled.
	// +optional
	ExternalURL string `json:"externalURL,omitempty"`

	// cas are the roots and intermediates, newest first, including retired
	// ones that are still in the trusted root.
	// +listType=atomic
	// +optional
	CAs []CAStatus `json:"cas,omitempty"`
}

// ShardStage is where a shard of the identity log is in its life.
// +kubebuilder:validation:Enum=Pending;Active;Frozen
type ShardStage string

const (
	// ShardPending is a shard that does not accept entries yet.
	ShardPending ShardStage = "Pending"
	// ShardActive is a shard that accepts entries, or a shard being frozen
	// whose writer has not stopped yet.
	ShardActive ShardStage = "Active"
	// ShardFrozen is a shard that accepts no more entries. It serves its
	// tiles and a final checkpoint signed at the end of its validity.
	ShardFrozen ShardStage = "Frozen"
)

// ShardStatus describes one shard of the identity log: a log with its own
// checkpoint key.
type ShardStatus struct {
	// shard is the shard's number.
	// +required
	Shard int32 `json:"shard"`

	// url is the shard's base URL, as the trusted root lists it: its own
	// external host, or its in-cluster Service.
	// +required
	URL string `json:"url"`

	// origin is the shard's checkpoint origin, the host of its URL.
	// +required
	Origin string `json:"origin"`

	// logID is the base64 log ID the trusted root lists the shard under:
	// the SHA-256 of its origin and checkpoint key.
	// +required
	LogID string `json:"logID"`

	// algorithm is the checkpoint key's ML-DSA parameter set.
	// +required
	Algorithm Algorithm `json:"algorithm"`

	// validFrom is the start of the shard's validity in the trusted root.
	// +required
	ValidFrom metav1.Time `json:"validFrom"`

	// validTo is the end of a frozen shard's validity in the trusted root,
	// set once its writer has stopped. Its final checkpoint is signed at
	// this time; an earlier one may not be its last.
	// +optional
	ValidTo *metav1.Time `json:"validTo,omitempty"`

	// stage is Pending until the shard accepts entries, then Active, then
	// Frozen once a newer shard has replaced it.
	// +required
	Stage ShardStage `json:"stage"`
}

// RekorStatus reports the identity log's endpoints and shards.
type RekorStatus struct {
	// url is the in-cluster base URL of the shard that accepts entries.
	// +optional
	URL string `json:"url,omitempty"`

	// externalURL is the base URL that takes entries through the Ingress,
	// when spec.rekor.ingress is enabled. It serves no reads: each shard's
	// url does.
	// +optional
	ExternalURL string `json:"externalURL,omitempty"`

	// shards are the log's shards, newest first.
	// +listType=atomic
	// +optional
	Shards []ShardStatus `json:"shards,omitempty"`
}

// Condition types set on SecureSignPQC.
const (
	// ConditionReady is True when every component of the instance is ready.
	ConditionReady = "Ready"
	// ConditionDegraded is True after repeated reconcile failures.
	ConditionDegraded = "Degraded"
	// ConditionTSAReady is True when the timestamp authority is available;
	// it is absent unless spec.fulcio is enabled.
	ConditionTSAReady = "TSAReady"
	// ConditionTSAIngressReady is True when the TSA Ingress is applied; it is
	// absent unless spec.tsa.ingress is enabled.
	ConditionTSAIngressReady = "TSAIngressReady"
	// ConditionCertificatesExpiring is True when a certificate in use
	// expires within the operator's expiry_warning window.
	ConditionCertificatesExpiring = "CertificatesExpiring"
	// ConditionTSACARotation is True while a TSA CA rotation rolls out,
	// with reason RotationHeld when a further raise waits for it.
	ConditionTSACARotation = "TSACARotation"
	// ConditionFulcioReady is True when Fulcio is available; it is absent
	// unless spec.fulcio is enabled.
	ConditionFulcioReady = "FulcioReady"
	// ConditionFulcioIngressReady is True when the Fulcio Ingress is
	// applied; it is absent unless spec.fulcio.ingress is enabled.
	ConditionFulcioIngressReady = "FulcioIngressReady"
	// ConditionFulcioCARotation is True while a Fulcio CA rotation rolls
	// out, with reason RotationHeld when a further raise waits for it.
	ConditionFulcioCARotation = "FulcioCARotation"
	// ConditionRekorReady is True when the identity log accepts entries; it
	// is absent while spec.rekor is disabled.
	ConditionRekorReady = "RekorReady"
	// ConditionRekorIngressReady is True when the Rekor Ingress is applied;
	// it is absent unless spec.rekor.ingress is enabled.
	ConditionRekorIngressReady = "RekorIngressReady"
	// ConditionRekorShardRotation is True while a new shard rolls out and
	// the one before it freezes, with reason RotationHeld when a further
	// raise waits for it.
	ConditionRekorShardRotation = "RekorShardRotation"
)

// FIPSAnnotation on a SecureSignPQC sets the FIPS 140-3 mode of its
// components: auto, the default, follows the node's kernel; on enables it;
// only also refuses algorithms FIPS does not approve.
const FIPSAnnotation = "pqc.rhtas.redhat.com/fips"

// SecureSignPQCStatus defines the observed state of SecureSignPQC.
type SecureSignPQCStatus struct {
	// version is the product version the running components were last
	// reconciled to.
	// +optional
	Version string `json:"version,omitempty"`

	// observedGeneration is the generation the conditions describe.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// conditions are the per-component conditions plus Ready and Degraded.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// tsa reports the timestamp authority's endpoints and keys.
	// +optional
	TSA TSAStatus `json:"tsa,omitzero"`

	// fulcio reports the Fulcio certificate authority's endpoints and CAs.
	// +optional
	Fulcio FulcioStatus `json:"fulcio,omitzero"`

	// rekor reports the identity log's endpoints and shards.
	// +optional
	Rekor RekorStatus `json:"rekor,omitzero"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.spec.version`
// +kubebuilder:printcolumn:name="TSA CA",type=string,JSONPath=`.status.tsa.ca.algorithm`,priority=1
// +kubebuilder:printcolumn:name="TSA Signer",type=string,JSONPath=`.status.tsa.signers[0].algorithm`,priority=1
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SecureSignPQC is one PQC signing deployment at a given product version.
// Its name prefixes Service names and is a label value, so it must be a
// DNS-1035 label short enough for the TSA's suffix, "-tsa"; longer Service
// names are shortened with a hash.
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 59 && self.metadata.name.matches('^[a-z]([-a-z0-9]*[a-z0-9])?$')",message="name must be a DNS-1035 label of at most 59 characters"
type SecureSignPQC struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of SecureSignPQC
	// +required
	Spec SecureSignPQCSpec `json:"spec"`

	// status defines the observed state of SecureSignPQC
	// +optional
	Status SecureSignPQCStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// SecureSignPQCList contains a list of SecureSignPQC
type SecureSignPQCList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []SecureSignPQC `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &SecureSignPQC{}, &SecureSignPQCList{})
		return nil
	})
}
