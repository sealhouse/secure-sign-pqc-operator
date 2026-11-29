package controller

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/pki"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/versions"
)

const (
	// rekorShard is the shard that accepts entries. Rotation, which starts
	// a new shard, is not supported yet.
	rekorShard = int32(1)

	rekorServicePort = 80
	rekorNginxPort   = 8080
	rekorServerPort  = 3000
	rekorKeyPath     = "/var/run/rhtas-pqc/rekor"
	rekorConfigPath  = "/etc/rhtas-pqc/rekor"
	rekorDataPath    = "/var/lib/rekor"
	// rekorLogDir holds the tiles and checkpoint, below the volume's root
	// so a filesystem's lost+found is not served.
	rekorLogDir = rekorDataPath + "/log"
	// rekorCheckpointInterval is how often the log signs a checkpoint; a
	// write waits for the next one.
	rekorCheckpointInterval = 2 * time.Second

	rekorOIDCConfigKey = "oidc-config.json"
	rekorNginxConfKey  = "nginx.conf"
	// RekorConfigHashAnnotation rolls the shard's pods when its
	// configuration changes.
	RekorConfigHashAnnotation = "pqc.rhtas.redhat.com/config-hash"

	// rekorAppName is the LabelName of the identity log's objects.
	rekorAppName = "rekor"

	RoleRekorKey = "rekor-key"
	RoleRekorLog = "rekor-log"
	// LabelShard is the shard number on a shard's objects.
	LabelShard = "pqc.rhtas.redhat.com/shard"

	// Data keys of a shard's log record, besides its public key.
	logOriginKey    = "origin"
	logValidFromKey = "valid-from"
)

// RekorName names the Rekor Ingress.
func RekorName(instance string) string { return labelName(instance, "-rekor") }

// RekorShardName names a shard's Deployment, Service and
// PersistentVolumeClaim.
func RekorShardName(instance string, shard int32) string {
	return labelName(instance, fmt.Sprintf("-rekor-%d", shard))
}

// RekorKeySecretName is the Secret holding a shard's checkpoint key.
func RekorKeySecretName(instance string, shard int32) string {
	return fmt.Sprintf("%s-rekor-key-%d", instance, shard)
}

// RekorLogName is the ConfigMap recording a shard's public key and origin.
// It outlives the key, so the trusted root keeps every shard.
func RekorLogName(instance string, shard int32) string {
	return fmt.Sprintf("%s-rekor-log-%d", instance, shard)
}

// RekorConfigName is the ConfigMap with the shards' server configuration.
func RekorConfigName(instance string) string { return instance + "-rekor-config" }

func rekorSelector(cr *pqcv1alpha1.SecureSignPQC, shard int32) map[string]string {
	return map[string]string{
		LabelName:     rekorAppName,
		LabelInstance: cr.Name,
		LabelShard:    strconv.Itoa(int(shard)),
	}
}

func rekorLabels(cr *pqcv1alpha1.SecureSignPQC, shard int32) map[string]string {
	l := rekorSelector(cr, shard)
	l[LabelComponent] = "transparency-log"
	l[LabelManagedBy] = ManagedBy
	l[labelVersion] = cr.Spec.Version
	return l
}

func rekorRecordLabels(cr *pqcv1alpha1.SecureSignPQC, role string, shard int32) map[string]string {
	return map[string]string{
		LabelInstance:  cr.Name,
		LabelManagedBy: ManagedBy,
		LabelKeyRole:   role,
		LabelShard:     strconv.Itoa(int(shard)),
	}
}

// logRecord is one shard's public key and origin.
type logRecord struct {
	shard     int32
	name      string
	origin    string
	pub       *mldsa.PublicKey
	validFrom time.Time
	logID     []byte
}

// url is the shard's base URL, whose host is its origin, as Sigstore
// clients derive it.
func (l logRecord) url() string { return "http://" + l.origin }

// ensureLogKey returns the shard's checkpoint key, creating it unless the
// shard's log record shows it existed: a log cannot change its key.
func (r *SecureSignPQCReconciler) ensureLogKey(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, shard int32) (*corev1.Secret, *mldsa.PrivateKey, error) {
	key := types.NamespacedName{Namespace: cr.Namespace, Name: RekorKeySecretName(cr.Name, shard)}
	var s corev1.Secret
	err := r.APIReader.Get(ctx, key, &s)
	if apierrors.IsNotFound(err) {
		var rec corev1.ConfigMap
		switch rerr := r.APIReader.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: RekorLogName(cr.Name, shard)}, &rec); {
		case rerr == nil:
			return nil, nil, invalidSecret(key.Name, fmt.Errorf("is missing, and shard %d's log record %s shows the shard has a key; restore it", shard, rec.Name))
		case !apierrors.IsNotFound(rerr):
			return nil, nil, rerr
		}
		sec, err := r.ensureSecret(ctx, key, rekorRecordLabels(cr, RoleRekorKey, shard), func() (map[string][]byte, error) {
			_, data, err := pki.NewLogKey()
			return data, err
		})
		if err != nil {
			return nil, nil, err
		}
		s = *sec
	} else if err != nil {
		return nil, nil, err
	}
	k, err := pki.DecodeLogKey(s.Data)
	if err != nil {
		return nil, nil, invalidSecret(s.Name, err)
	}
	return &s, k, nil
}

// ensureLogRecord creates the shard's log record from its key and returns
// every shard's record, newest first.
func (r *SecureSignPQCReconciler) ensureLogRecord(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, shard int32, k *mldsa.PrivateKey) ([]logRecord, error) {
	key := types.NamespacedName{Namespace: cr.Namespace, Name: RekorLogName(cr.Name, shard)}
	cm := &corev1.ConfigMap{}
	if _, err := r.createIfAbsent(ctx, key, cm, func() error {
		pub, err := pki.EncodePublicKey(k.PublicKey())
		if err != nil {
			return err
		}
		*cm = corev1.ConfigMap{
			Namespace: key.Namespace, Name: key.Name,
			Labels: rekorRecordLabels(cr, RoleRekorLog, shard),
			Data: map[string]string{
				pki.PublicKeyPEM: string(pub),
				logOriginKey:     RekorShardName(cr.Name, shard) + "." + cr.Namespace + ".svc",
				logValidFromKey:  time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
			},
		}
		return nil
	}); err != nil {
		return nil, err
	}
	records, err := r.listLogRecords(ctx, cr)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(records, func(l logRecord) bool { return l.shard == shard })
	if i < 0 {
		return nil, fmt.Errorf("log record %s is not listed", key.Name)
	}
	if !records[i].pub.Equal(k.PublicKey()) {
		return nil, invalidConfigMap(key.Name, fmt.Errorf("does not match the key in Secret %s", RekorKeySecretName(cr.Name, shard)))
	}
	return records, nil
}

// listLogRecords returns every shard's log record, newest first.
func (r *SecureSignPQCReconciler) listLogRecords(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC) ([]logRecord, error) {
	var list corev1.ConfigMapList
	if err := r.APIReader.List(ctx, &list, client.InNamespace(cr.Namespace),
		client.MatchingLabels{LabelInstance: cr.Name, LabelKeyRole: RoleRekorLog}); err != nil {
		return nil, err
	}
	records := make([]logRecord, 0, len(list.Items))
	for i := range list.Items {
		rec, err := decodeLogRecord(&list.Items[i])
		if err != nil {
			return nil, invalidConfigMap(list.Items[i].Name, err)
		}
		records = append(records, rec)
	}
	slices.SortFunc(records, func(a, b logRecord) int { return int(b.shard - a.shard) })
	return records, nil
}

func decodeLogRecord(cm *corev1.ConfigMap) (logRecord, error) {
	shard, err := labelGeneration(cm, LabelShard)
	if err != nil {
		return logRecord{}, err
	}
	pub, err := pki.DecodeLogPublicKey([]byte(cm.Data[pki.PublicKeyPEM]))
	if err != nil {
		return logRecord{}, fmt.Errorf("%s: %w", pki.PublicKeyPEM, err)
	}
	origin := cm.Data[logOriginKey]
	if origin == "" {
		return logRecord{}, fmt.Errorf("no %s", logOriginKey)
	}
	from, err := time.Parse(time.RFC3339, cm.Data[logValidFromKey])
	if err != nil {
		return logRecord{}, fmt.Errorf("%s: %w", logValidFromKey, err)
	}
	return logRecord{shard: shard, name: cm.Name, origin: origin, pub: pub, validFrom: from, logID: pki.LogID(origin, pub)}, nil
}

// logRecords are the identity log's shards, newest first.
type logRecords []logRecord

func (logRecords) component() string { return rekorAppName }

// addTo lists each shard, oldest first, under its log ID.
func (lr logRecords) addTo(_ *pqcv1alpha1.SecureSignPQC, tr *prototrustroot.TrustedRoot) {
	for _, l := range slices.Backward(lr) {
		der, err := x509.MarshalPKIXPublicKey(l.pub)
		if err != nil {
			// The key was parsed from this DER's PEM.
			continue
		}
		tr.Tlogs = append(tr.Tlogs, &prototrustroot.TransparencyLogInstance{
			BaseUrl:       l.url(),
			HashAlgorithm: protocommon.HashAlgorithm_SHA2_256,
			PublicKey: &protocommon.PublicKey{
				RawBytes:   der,
				KeyDetails: protocommon.PublicKeyDetails_ML_DSA_44,
				ValidFor:   &protocommon.TimeRange{Start: timestamppb.New(l.validFrom)},
			},
			LogId: &protocommon.LogId{KeyId: l.logID},
		})
	}
}

// listsLog reports whether tr lists the log with logID.
func listsLog(logID []byte) func(*prototrustroot.TrustedRoot) bool {
	return func(tr *prototrustroot.TrustedRoot) bool {
		return slices.ContainsFunc(tr.GetTlogs(), func(t *prototrustroot.TransparencyLogInstance) bool {
			return bytes.Equal(t.GetLogId().GetKeyId(), logID)
		})
	}
}

// rekorNginxConf serves the log's checkpoint and tiles from the volume and
// passes the write API to rekor-server. Dotfiles, which hold the antispam
// database, are refused.
const rekorNginxConf = `worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events {
  worker_connections 1024;
}
http {
  access_log off;
  server_tokens off;
  sendfile on;
  client_body_temp_path /tmp/client_body;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
  server {
    listen 8080;
    listen [::]:8080;
    root ` + rekorLogDir + `;
    default_type application/octet-stream;
    location ~ /\. {
      deny all;
    }
    location = /checkpoint {
      default_type text/plain;
      add_header Cache-Control "no-cache" always;
    }
    location /tile/ {
      add_header Cache-Control "public, max-age=31536000, immutable" always;
      location ~ \.p/ {
        add_header Cache-Control "no-cache" always;
      }
    }
    location /api/ {
      client_max_body_size 4m;
      proxy_pass http://127.0.0.1:3000;
    }
    location = /healthz {
      proxy_pass http://127.0.0.1:3000;
    }
    location / {
      return 404;
    }
  }
}
`

// rekorOIDCConfig lists no OIDC issuers: entries are signed with public
// keys until an issuer is configured.
const rekorOIDCConfig = `{"OIDCIssuers":{}}`

func rekorConfigData() map[string]string {
	return map[string]string{rekorOIDCConfigKey: rekorOIDCConfig, rekorNginxConfKey: rekorNginxConf}
}

func configHash(data map[string]string) string {
	h := sha256.New()
	for _, k := range slices.Sorted(maps.Keys(data)) {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(data[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func rekorConfigMap(cr *pqcv1alpha1.SecureSignPQC) *corev1ac.ConfigMapApplyConfiguration {
	return corev1ac.ConfigMap(RekorConfigName(cr.Name), cr.Namespace).
		WithLabels(map[string]string{LabelName: rekorAppName, LabelInstance: cr.Name, LabelManagedBy: ManagedBy}).
		WithOwnerReferences(ownerReference(cr)).
		WithData(rekorConfigData())
}

// rekorResources are the rekor-server container's requests and limits
// unless spec.rekor.resources is set.
var rekorResources = pqcv1alpha1.ResourceRequirements{
	Requests: corev1.ResourceList{
		corev1.ResourceCPU:    resourceQuantity("50m"),
		corev1.ResourceMemory: resourceQuantity("128Mi"),
	},
	Limits: corev1.ResourceList{
		corev1.ResourceMemory: resourceQuantity("1Gi"),
	},
}

// nginxResources are the nginx sidecar's requests and limits.
var nginxResources = corev1.ResourceList{
	corev1.ResourceCPU:    resourceQuantity("10m"),
	corev1.ResourceMemory: resourceQuantity("16Mi"),
}

func rekorDeployment(cr *pqcv1alpha1.SecureSignPQC, rec logRecord, keySecret, image, nginxImage, fips string) (*appsv1ac.DeploymentApplyConfiguration, error) {
	labels := rekorLabels(cr, rec.shard)
	args := []string{
		"serve-identity",
		// An empty address listens on every address, IPv4 and IPv6.
		"--http-address=",
		fmt.Sprintf("--http-port=%d", rekorServerPort),
		"--hostname=" + rec.origin,
		"--storage-dir=" + rekorLogDir,
		"--signer-filepath=" + rekorKeyPath + "/" + pki.KeyPEM,
		"--oidc-config=" + rekorConfigPath + "/" + rekorOIDCConfigKey,
		"--persistent-antispam",
		"--checkpoint-interval=" + rekorCheckpointInterval.String(),
	}
	server := corev1ac.Container().
		WithName("rekor-server").
		WithImage(image).
		WithArgs(args...).
		WithPorts(corev1ac.ContainerPort().WithName("api").WithContainerPort(rekorServerPort).WithProtocol(corev1.ProtocolTCP)).
		WithReadinessProbe(corev1ac.Probe().WithPeriodSeconds(5).WithHTTPGet(corev1ac.HTTPGetAction().
			WithPath("/healthz").WithPort(intstr.FromString("api")))).
		WithLivenessProbe(corev1ac.Probe().WithPeriodSeconds(20).WithFailureThreshold(3).WithHTTPGet(corev1ac.HTTPGetAction().
			WithPath("/healthz").WithPort(intstr.FromString("api")))).
		WithEnv(corev1ac.EnvVar().WithName("GODEBUG").WithValue("fips140="+fips)).
		WithSecurityContext(restrictedContainerSecurityContext()).
		WithVolumeMounts(
			corev1ac.VolumeMount().WithName("key").WithMountPath(rekorKeyPath).WithReadOnly(true),
			corev1ac.VolumeMount().WithName("config").WithMountPath(rekorConfigPath).WithReadOnly(true),
			corev1ac.VolumeMount().WithName("data").WithMountPath(rekorDataPath),
			corev1ac.VolumeMount().WithName("tmp").WithMountPath("/tmp"),
		)
	nginx := corev1ac.Container().
		WithName("nginx").
		WithImage(nginxImage).
		WithArgs("-c", rekorConfigPath+"/"+rekorNginxConfKey, "-e", "/dev/stderr", "-g", "daemon off;").
		WithPorts(corev1ac.ContainerPort().WithName("http").WithContainerPort(rekorNginxPort).WithProtocol(corev1.ProtocolTCP)).
		WithReadinessProbe(corev1ac.Probe().WithPeriodSeconds(5).WithHTTPGet(corev1ac.HTTPGetAction().
			WithPath("/checkpoint").WithPort(intstr.FromString("http")))).
		WithLivenessProbe(corev1ac.Probe().WithPeriodSeconds(20).WithFailureThreshold(3).WithTCPSocket(corev1ac.TCPSocketAction().
			WithPort(intstr.FromString("http")))).
		WithResources(corev1ac.ResourceRequirements().WithRequests(nginxResources).WithLimits(corev1.ResourceList{
			corev1.ResourceMemory: resourceQuantity("64Mi"),
		})).
		WithSecurityContext(restrictedContainerSecurityContext()).
		WithVolumeMounts(
			corev1ac.VolumeMount().WithName("config").WithMountPath(rekorConfigPath).WithReadOnly(true),
			corev1ac.VolumeMount().WithName("data").WithMountPath(rekorDataPath).WithReadOnly(true),
			corev1ac.VolumeMount().WithName("nginx-tmp").WithMountPath("/tmp"),
		)

	pod := corev1ac.PodSpec().
		WithAutomountServiceAccountToken(false).
		WithSecurityContext(restrictedPodSecurityContext()).
		WithVolumes(
			corev1ac.Volume().WithName("key").WithSecret(corev1ac.SecretVolumeSource().
				WithSecretName(keySecret).
				WithItems(corev1ac.KeyToPath().WithKey(pki.KeyPEM).WithPath(pki.KeyPEM))),
			corev1ac.Volume().WithName("config").WithConfigMap(corev1ac.ConfigMapVolumeSource().
				WithName(RekorConfigName(cr.Name))),
			corev1ac.Volume().WithName("data").WithPersistentVolumeClaim(corev1ac.PersistentVolumeClaimVolumeSource().
				WithClaimName(RekorShardName(cr.Name, rec.shard))),
			corev1ac.Volume().WithName("tmp").WithEmptyDir(corev1ac.EmptyDirVolumeSource()),
			corev1ac.Volume().WithName("nginx-tmp").WithEmptyDir(corev1ac.EmptyDirVolumeSource()),
		)
	if err := applyPodOptions(pod, server, cr.Spec.Rekor.PodOptions, rekorResources); err != nil {
		return nil, err
	}
	pod.WithContainers(server, nginx)

	return appsv1ac.Deployment(RekorShardName(cr.Name, rec.shard), cr.Namespace).
		WithLabels(labels).
		WithOwnerReferences(ownerReference(cr)).
		WithSpec(appsv1ac.DeploymentSpec().
			// One writer per volume: the old pod stops before a new one
			// opens the log.
			WithReplicas(1).
			WithStrategy(appsv1ac.DeploymentStrategy().WithType(appsv1.RecreateDeploymentStrategyType)).
			WithSelector(metav1ac.LabelSelector().WithMatchLabels(rekorSelector(cr, rec.shard))).
			WithTemplate(corev1ac.PodTemplateSpec().
				WithLabels(labels).
				WithAnnotations(map[string]string{RekorConfigHashAnnotation: configHash(rekorConfigData())}).
				WithSpec(pod))), nil
}

func rekorService(cr *pqcv1alpha1.SecureSignPQC, shard int32) *corev1ac.ServiceApplyConfiguration {
	return corev1ac.Service(RekorShardName(cr.Name, shard), cr.Namespace).
		WithLabels(rekorLabels(cr, shard)).
		WithOwnerReferences(ownerReference(cr)).
		WithSpec(corev1ac.ServiceSpec().
			WithType(corev1.ServiceTypeClusterIP).
			WithSelector(rekorSelector(cr, shard)).
			WithPorts(corev1ac.ServicePort().
				WithName("http").
				WithPort(rekorServicePort).
				WithTargetPort(intstr.FromString("http")).
				WithProtocol(corev1.ProtocolTCP)))
}

// rekorPVC is a shard's volume. It has no owner, so deleting the instance
// keeps the log's entries.
func rekorPVC(cr *pqcv1alpha1.SecureSignPQC, shard int32) *corev1ac.PersistentVolumeClaimApplyConfiguration {
	size := resourceQuantity("5Gi")
	if s := cr.Spec.Rekor.Storage.Size; s != nil {
		size = *s
	}
	spec := corev1ac.PersistentVolumeClaimSpec().
		WithAccessModes(corev1.ReadWriteOnce).
		WithResources(corev1ac.VolumeResourceRequirements().WithRequests(corev1.ResourceList{corev1.ResourceStorage: size}))
	if c := cr.Spec.Rekor.Storage.StorageClassName; c != "" {
		spec.WithStorageClassName(c)
	}
	l := rekorSelector(cr, shard)
	l[LabelManagedBy] = ManagedBy
	return corev1ac.PersistentVolumeClaim(RekorShardName(cr.Name, shard), cr.Namespace).
		WithLabels(l).
		WithSpec(spec)
}

func rekorIngressTarget(cr *pqcv1alpha1.SecureSignPQC) ingressTarget {
	return ingressTarget{
		spec: cr.Spec.Rekor.Ingress, field: "spec.rekor.ingress",
		name: RekorName(cr.Name), service: RekorShardName(cr.Name, rekorShard),
		labels: rekorLabels(cr, rekorShard), condition: pqcv1alpha1.ConditionRekorIngressReady,
	}
}

// reconcileRekor converges the identity log and reports its rollout. The
// trusted root lists a shard before its server starts, so no entry is
// written to a log clients cannot verify.
func (r *SecureSignPQCReconciler) reconcileRekor(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, profile *versions.Profile) (rollout, error) {
	image, err := profile.Image(versions.ImageRekor)
	if err != nil {
		return rollout{}, err
	}
	nginxImage, err := profile.Image(versions.ImageNginx)
	if err != nil {
		return rollout{}, err
	}
	fips, err := fipsMode(cr)
	if err != nil {
		return rollout{}, err
	}
	secret, k, err := r.ensureLogKey(ctx, cr, rekorShard)
	if err != nil {
		return rollout{}, err
	}
	records, err := r.ensureLogRecord(ctx, cr, rekorShard, k)
	if err != nil {
		return rollout{}, err
	}
	current := records[slices.IndexFunc(records, func(l logRecord) bool { return l.shard == rekorShard })]
	if err := r.publishTrustedRoot(ctx, cr, logRecords(records), listsLog(current.logID),
		fmt.Sprintf("Rekor shard %d", rekorShard)); err != nil {
		return rollout{}, err
	}

	if err := r.Apply(ctx, rekorConfigMap(cr), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return rollout{}, err
	}
	if err := r.Apply(ctx, rekorPVC(cr, rekorShard), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		if apierrors.IsInvalid(err) {
			return rollout{}, &blockedError{
				reason: "InvalidStorage",
				msg:    fmt.Sprintf("the Rekor PersistentVolumeClaim was refused; spec.rekor.storage.size cannot be lowered, and can be raised only where the storage class allows expansion: %v", err),
			}
		}
		return rollout{}, err
	}
	if err := r.Apply(ctx, rekorService(cr, rekorShard), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return rollout{}, err
	}
	d, err := rekorDeployment(cr, current, secret.Name, image, nginxImage, fips)
	if err != nil {
		return rollout{}, err
	}
	if err := r.Apply(ctx, d, client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		if apierrors.IsInvalid(err) {
			return rollout{}, &blockedError{
				reason: "InvalidPodOptions",
				msg:    fmt.Sprintf("the Rekor Deployment was refused; check spec.rekor's resources and scheduling fields: %v", err),
			}
		}
		return rollout{}, err
	}
	var live appsv1.Deployment
	if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: RekorShardName(cr.Name, rekorShard)}, &live); err != nil {
		return rollout{}, err
	}
	ro := deploymentRollout(&live, image)
	if !ro.available && ro.reason == "" {
		var pvc corev1.PersistentVolumeClaim
		if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: RekorShardName(cr.Name, rekorShard)}, &pvc); err != nil {
			return rollout{}, err
		}
		if pvc.Status.Phase == corev1.ClaimPending {
			ro.reason, ro.message = "StoragePending", fmt.Sprintf("PersistentVolumeClaim %s is Pending", pvc.Name)
		}
	}
	setRekorShards(cr, records, ro.available)
	if ro.available {
		cr.Status.Rekor.URL = current.url()
		logf.FromContext(ctx).V(1).Info("identity log available", "shard", rekorShard, "origin", current.origin)
	}
	return ro, nil
}

// setRekorShards records the shards in status. The shard that accepts
// entries is Pending until it first does.
func setRekorShards(cr *pqcv1alpha1.SecureSignPQC, records []logRecord, available bool) {
	wasActive := map[int32]bool{}
	for _, s := range cr.Status.Rekor.Shards {
		wasActive[s.Shard] = s.Stage == pqcv1alpha1.KeyActive
	}
	shards := make([]pqcv1alpha1.ShardStatus, 0, len(records))
	for _, l := range records {
		stage := pqcv1alpha1.KeyPending
		if l.shard == rekorShard && (available || wasActive[l.shard]) {
			stage = pqcv1alpha1.KeyActive
		}
		shards = append(shards, pqcv1alpha1.ShardStatus{
			Shard:     l.shard,
			URL:       l.url(),
			Origin:    l.origin,
			LogID:     base64.StdEncoding.EncodeToString(l.logID),
			Algorithm: pki.LogAlgorithm,
			ValidFrom: metav1.NewTime(l.validFrom),
			Stage:     stage,
		})
	}
	cr.Status.Rekor.Shards = shards
}
