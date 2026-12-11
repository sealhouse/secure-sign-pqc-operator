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
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/pki"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/versions"
)

const (
	rekorServicePort = 80
	rekorNginxPort   = 8080
	rekorServerPort  = 3000
	rekorKeyPath     = "/var/run/rhtas-pqc/rekor"
	rekorConfigPath  = "/etc/rhtas-pqc/rekor"
	// rekorRecordPath is where a frozen shard mounts its log record, whose
	// final checkpoint it serves.
	rekorRecordPath = "/etc/rhtas-pqc/rekor-log"
	rekorDataPath   = "/var/lib/rekor"
	// rekorLogDir holds the tiles and checkpoint, below the volume's root
	// so a filesystem's lost+found is not served.
	rekorLogDir = rekorDataPath + "/log"
	// rekorCheckpointInterval is how often the log signs a checkpoint; a
	// write waits for the next one.
	rekorCheckpointInterval = 2 * time.Second

	rekorOIDCConfigKey      = "oidc-config.json"
	rekorNginxConfKey       = "nginx.conf"
	rekorNginxFrozenConfKey = "nginx-frozen.conf"
	// RekorConfigHashAnnotation rolls the shard's pods when its
	// configuration changes.
	RekorConfigHashAnnotation = "pqc.rhtas.redhat.com/config-hash"

	// rekorAppName is the LabelName of the identity log's objects.
	rekorAppName = "rekor"

	RoleRekorKey = "rekor-key"
	RoleRekorLog = "rekor-log"
	// LabelShard is the shard number on a shard's objects.
	LabelShard = "pqc.rhtas.redhat.com/shard"

	// Data keys of a shard's log record, besides its public key. A frozen
	// shard's record has valid-to and its final checkpoint, signed then.
	logOriginKey     = "origin"
	logURLKey        = "url"
	logValidFromKey  = "valid-from"
	logValidToKey    = "valid-to"
	logCheckpointKey = "checkpoint"

	// rekorCheckpointPath and rekorEntriesPath are a shard's C2SP
	// checkpoint and its write API, below its base URL.
	rekorCheckpointPath = "/api/v2/checkpoint"
	rekorEntriesPath    = "/api/v2/log/entries"
)

// RekorName names the Rekor Ingress that takes entries.
func RekorName(instance string) string { return labelName(instance, "-rekor") }

// RekorShardName names a shard's Deployment, Service, PersistentVolumeClaim
// and Ingress.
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
	shard  int32
	name   string
	origin string
	// baseURL is the shard's URL in the trusted root, whose host is its
	// origin, as Sigstore clients derive it.
	baseURL   string
	pub       *mldsa.PublicKey
	validFrom time.Time
	validTo   time.Time
	logID     []byte
	// checkpoint is a frozen shard's final checkpoint.
	checkpoint string
}

// frozen reports whether the shard has stopped accepting entries.
func (l logRecord) frozen() bool { return !l.validTo.IsZero() }

func (l logRecord) url() string { return l.baseURL }

// rekorServiceHost is a shard's in-cluster host.
func rekorServiceHost(cr *pqcv1alpha1.SecureSignPQC, shard int32) string {
	return RekorShardName(cr.Name, shard) + "." + cr.Namespace + ".svc"
}

// external reports whether the shard's origin is its own external host.
func (l logRecord) external(cr *pqcv1alpha1.SecureSignPQC) bool {
	return l.origin != rekorServiceHost(cr, l.shard)
}

// newShardURL is a new shard's origin and base URL: its own host through
// the Ingress when that is enabled, else its in-cluster Service. Both are
// fixed in the trusted root, so a host that cannot be served over TLS
// blocks the shard.
func (r *SecureSignPQCReconciler) newShardURL(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, shard int32) (string, string, error) {
	ing := cr.Spec.Rekor.Ingress
	if !ing.Enabled {
		host := rekorServiceHost(cr, shard)
		return host, "http://" + host, nil
	}
	openshift, err := r.servesRoutes()
	if err != nil {
		return "", "", err
	}
	if !openshift && ing.TLSSecretName == "" {
		return "", "", ingressTLSRequired("spec.rekor.ingress")
	}
	host, err := r.domainHost(ctx, RekorShardName(cr.Name, shard)+"-"+cr.Namespace, ing.Domain, "spec.rekor.ingress.domain", openshift)
	if err != nil {
		return "", "", err
	}
	return host, "https://" + host, nil
}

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
		origin, baseURL, err := r.newShardURL(ctx, cr, shard)
		if err != nil {
			return err
		}
		*cm = corev1.ConfigMap{
			Namespace: key.Namespace, Name: key.Name,
			Labels: rekorRecordLabels(cr, RoleRekorLog, shard),
			Data: map[string]string{
				pki.PublicKeyPEM: string(pub),
				logOriginKey:     origin,
				logURLKey:        baseURL,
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
	// A record from before shards had external hosts has no url.
	baseURL := cm.Data[logURLKey]
	if baseURL == "" {
		baseURL = "http://" + origin
	}
	if u, err := url.Parse(baseURL); err != nil || u.Host != origin || u.Path != "" {
		return logRecord{}, fmt.Errorf("%s %q is not a base URL at origin %s", logURLKey, baseURL, origin)
	}
	rec := logRecord{shard: shard, name: cm.Name, origin: origin, baseURL: baseURL, pub: pub, validFrom: from, logID: pki.LogID(origin, pub)}
	if v, ok := cm.Data[logValidToKey]; ok {
		if rec.validTo, err = time.Parse(time.RFC3339, v); err != nil {
			return logRecord{}, fmt.Errorf("%s: %w", logValidToKey, err)
		}
		rec.checkpoint = cm.Data[logCheckpointKey]
	}
	return rec, nil
}

// freezeLogRecord records the end of a shard's validity, once, after its
// writer has stopped, with its last checkpoint signed again at that end: a
// checkpoint signed no earlier than the end is the final one. The end is
// rounded up so it follows the last entry. It returns the frozen record.
func (r *SecureSignPQCReconciler) freezeLogRecord(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, l logRecord, k *mldsa.PrivateKey) (logRecord, error) {
	var cm corev1.ConfigMap
	if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: l.name}, &cm); err != nil {
		return logRecord{}, err
	}
	if _, ok := cm.Data[logValidToKey]; ok {
		return decodeLogRecord(&cm)
	}
	served, err := r.readCheckpoint(ctx, "http://"+rekorServiceHost(cr, l.shard)+rekorCheckpointPath)
	if err != nil {
		return logRecord{}, fmt.Errorf("read shard %d's last checkpoint: %w", l.shard, err)
	}
	last, err := pki.OpenCheckpoint(served, l.origin, l.pub)
	if err != nil {
		return logRecord{}, fmt.Errorf("shard %d's last checkpoint: %w", l.shard, err)
	}
	end := time.Now().UTC().Add(time.Second).Truncate(time.Second)
	final, err := pki.SignCheckpoint(last.Checkpoint, k, end)
	if err != nil {
		return logRecord{}, err
	}
	cm.Data[logCheckpointKey] = string(final)
	cm.Data[logValidToKey] = end.Format(time.RFC3339)
	if err := r.Update(ctx, &cm); err != nil {
		return logRecord{}, err
	}
	logf.FromContext(ctx).Info("froze identity log shard", "shard", l.shard, "validTo", cm.Data[logValidToKey], "size", last.Size)
	l.validTo, l.checkpoint = end, string(final)
	return l, nil
}

// readCheckpoint fetches a shard's checkpoint from its Service.
func (r *SecureSignPQCReconciler) readCheckpoint(ctx context.Context, addr string) ([]byte, error) {
	if r.ReadCheckpoint != nil {
		return r.ReadCheckpoint(ctx, addr)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", addr, res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, 64<<10))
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
				ValidFor:   l.validity(),
			},
			LogId: &protocommon.LogId{KeyId: l.logID},
		})
	}
}

func (l logRecord) validity() *protocommon.TimeRange {
	v := &protocommon.TimeRange{Start: timestamppb.New(l.validFrom)}
	if l.frozen() {
		v.End = timestamppb.New(l.validTo)
	}
	return v
}

// listsLogs reports whether tr lists every shard in lr, a frozen one with
// the end of its validity.
func listsLogs(lr []logRecord) func(*prototrustroot.TrustedRoot) bool {
	return func(tr *prototrustroot.TrustedRoot) bool {
		for _, l := range lr {
			if !slices.ContainsFunc(tr.GetTlogs(), func(t *prototrustroot.TransparencyLogInstance) bool {
				return bytes.Equal(t.GetLogId().GetKeyId(), l.logID) && (!l.frozen() || t.GetPublicKey().GetValidFor().GetEnd() != nil)
			}) {
				return false
			}
		}
		return true
	}
}

// rekorNginxConf serves a shard's checkpoint and tiles from the volume
// under its C2SP base URL, /api/v2, and passes entries to rekor-server. A
// frozen shard has no rekor-server: it refuses entries and serves its final
// checkpoint from its log record, its volume's until the record has one.
// Dotfiles, which hold the antispam database, are refused.
func rekorNginxConf(frozen bool) string {
	checkpoint := `    location = ` + rekorCheckpointPath + ` {
      default_type text/plain;
      add_header Cache-Control "no-cache" always;
      rewrite ^ /checkpoint break;
    }
`
	write := `    location = ` + rekorEntriesPath + ` {
      client_max_body_size 4m;
      proxy_pass http://127.0.0.1:3000;
    }
    location = /healthz {
      proxy_pass http://127.0.0.1:3000;
    }
`
	if frozen {
		checkpoint = `    location = ` + rekorCheckpointPath + ` {
      default_type text/plain;
      add_header Cache-Control "no-cache" always;
      root ` + rekorRecordPath + `;
      try_files /` + logCheckpointKey + ` @volume_checkpoint;
    }
    location @volume_checkpoint {
      default_type text/plain;
      add_header Cache-Control "no-cache" always;
      rewrite ^ /checkpoint break;
    }
`
		write = `    location = ` + rekorEntriesPath + ` {
      default_type text/plain;
      return 405 "This log has been frozen, please switch to the latest log.\n";
    }
    location = /healthz {
      default_type text/plain;
      return 200 "ok\n";
    }
`
	}
	return `worker_processes 1;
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
` + checkpoint + `    location /api/v2/tile/ {
      add_header Cache-Control "public, max-age=31536000, immutable" always;
      rewrite ^/api/v2(/.*)$ $1 break;
    }
    location ~ ^/api/v2/tile/.*\.p/ {
      add_header Cache-Control "no-cache" always;
      rewrite ^/api/v2(/.*)$ $1 break;
    }
` + write + `    location / {
      return 404;
    }
  }
}
`
}

// rekorNoIssuers is the issuer file with none: entries are signed with
// public keys only. A frozen shard's pods hash their configuration with it,
// as they take no entries.
const rekorNoIssuers = `{"OIDCIssuers":{}}`

func rekorConfigData(issuers string) map[string]string {
	return map[string]string{
		rekorOIDCConfigKey:      issuers,
		rekorNginxConfKey:       rekorNginxConf(false),
		rekorNginxFrozenConfKey: rekorNginxConf(true),
	}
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

func rekorConfigMap(cr *pqcv1alpha1.SecureSignPQC, oidc oidcConfig) *corev1ac.ConfigMapApplyConfiguration {
	return corev1ac.ConfigMap(RekorConfigName(cr.Name), cr.Namespace).
		WithLabels(map[string]string{LabelName: rekorAppName, LabelInstance: cr.Name, LabelManagedBy: ManagedBy}).
		WithOwnerReferences(ownerReference(cr)).
		WithData(rekorConfigData(oidc.file))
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

// rekorDeployment is a shard's Deployment: rekor-server and nginx, or nginx
// alone once the shard is frozen, with no key mounted.
func rekorDeployment(cr *pqcv1alpha1.SecureSignPQC, rec logRecord, keySecret, image, nginxImage, fips string, frozen bool, oidc oidcConfig) (*appsv1ac.DeploymentApplyConfiguration, error) {
	labels := rekorLabels(cr, rec.shard)
	hash := configHash(rekorConfigData(rekorNoIssuers))
	// One writer per volume: the old pod stops before a new one opens the
	// log.
	strategy := appsv1ac.DeploymentStrategy().WithType(appsv1.RecreateDeploymentStrategyType)
	confKey := rekorNginxConfKey
	if frozen {
		confKey = rekorNginxFrozenConfKey
	}
	nginx := corev1ac.Container().
		WithName("nginx").
		WithImage(nginxImage).
		WithArgs("-c", rekorConfigPath+"/"+confKey, "-e", "/dev/stderr", "-g", "daemon off;").
		WithPorts(corev1ac.ContainerPort().WithName("http").WithContainerPort(rekorNginxPort).WithProtocol(corev1.ProtocolTCP)).
		WithReadinessProbe(corev1ac.Probe().WithPeriodSeconds(5).WithHTTPGet(corev1ac.HTTPGetAction().
			WithPath(rekorCheckpointPath).WithPort(intstr.FromString("http")))).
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
			corev1ac.Volume().WithName("config").WithConfigMap(corev1ac.ConfigMapVolumeSource().
				WithName(RekorConfigName(cr.Name))),
			corev1ac.Volume().WithName("data").WithPersistentVolumeClaim(corev1ac.PersistentVolumeClaimVolumeSource().
				WithClaimName(RekorShardName(cr.Name, rec.shard))),
			corev1ac.Volume().WithName("nginx-tmp").WithEmptyDir(corev1ac.EmptyDirVolumeSource()),
		)
	if frozen {
		nginx.WithVolumeMounts(corev1ac.VolumeMount().WithName("record").WithMountPath(rekorRecordPath).WithReadOnly(true))
		pod.WithVolumes(corev1ac.Volume().WithName("record").WithConfigMap(corev1ac.ConfigMapVolumeSource().
			WithName(rec.name).
			WithItems(corev1ac.KeyToPath().WithKey(logCheckpointKey).WithPath(logCheckpointKey)).
			WithOptional(true)))
		if err := applyScheduling(pod, cr.Spec.Rekor.PodOptions); err != nil {
			return nil, err
		}
		pod.WithContainers(nginx)
		if rec.frozen() {
			data := rekorConfigData(rekorNoIssuers)
			data[logCheckpointKey] = rec.checkpoint
			hash = configHash(data)
			// No writer is left, so a new pod starts before the old one
			// stops, on its node, where the volume is attached.
			strategy = appsv1ac.DeploymentStrategy().WithType(appsv1.RollingUpdateDeploymentStrategyType).
				WithRollingUpdate(appsv1ac.RollingUpdateDeployment().
					WithMaxSurge(intstr.FromInt32(1)).WithMaxUnavailable(intstr.FromInt32(0)))
			withSameNodeAffinity(pod, rekorSelector(cr, rec.shard))
		}
	} else {
		server := corev1ac.Container().
			WithName("rekor-server").
			WithImage(image).
			WithArgs(
				"serve-identity",
				// An empty address listens on every address, IPv4 and IPv6.
				"--http-address=",
				fmt.Sprintf("--http-port=%d", rekorServerPort),
				"--hostname="+rec.origin,
				"--storage-dir="+rekorLogDir,
				"--signer-filepath="+rekorKeyPath+"/"+pki.KeyPEM,
				"--oidc-config="+rekorConfigPath+"/"+rekorOIDCConfigKey,
				"--persistent-antispam",
				"--checkpoint-interval="+rekorCheckpointInterval.String(),
			).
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
		pod.WithVolumes(
			corev1ac.Volume().WithName("key").WithSecret(corev1ac.SecretVolumeSource().
				WithSecretName(keySecret).
				WithItems(corev1ac.KeyToPath().WithKey(pki.KeyPEM).WithPath(pki.KeyPEM))),
			corev1ac.Volume().WithName("tmp").WithEmptyDir(corev1ac.EmptyDirVolumeSource()),
		)
		oidc.addToPod(pod)
		if err := applyPodOptions(pod, server, cr.Spec.Rekor.PodOptions, rekorResources); err != nil {
			return nil, err
		}
		pod.WithContainers(server, nginx)
		hash = configHash(rekorConfigData(oidc.file))
	}

	return appsv1ac.Deployment(RekorShardName(cr.Name, rec.shard), cr.Namespace).
		WithLabels(labels).
		WithOwnerReferences(ownerReference(cr)).
		WithSpec(appsv1ac.DeploymentSpec().
			WithReplicas(1).
			WithStrategy(strategy).
			WithSelector(metav1ac.LabelSelector().WithMatchLabels(rekorSelector(cr, rec.shard))).
			WithTemplate(corev1ac.PodTemplateSpec().
				WithLabels(labels).
				WithAnnotations(map[string]string{RekorConfigHashAnnotation: hash}).
				WithSpec(pod))), nil
}

// withSameNodeAffinity requires pod to run on a node with a pod matching
// selector, when there is one, besides any affinity it has.
func withSameNodeAffinity(pod *corev1ac.PodSpecApplyConfiguration, selector map[string]string) {
	if pod.Affinity == nil {
		pod.WithAffinity(corev1ac.Affinity())
	}
	if pod.Affinity.PodAffinity == nil {
		pod.Affinity.WithPodAffinity(corev1ac.PodAffinity())
	}
	pod.Affinity.PodAffinity.WithRequiredDuringSchedulingIgnoredDuringExecution(corev1ac.PodAffinityTerm().
		WithLabelSelector(metav1ac.LabelSelector().WithMatchLabels(selector)).
		WithTopologyKey(corev1.LabelHostname))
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

// rekorIngressTargets are the Ingress that takes entries for the writer,
// which serves no reads, and an Ingress for each shard with its own host,
// which serves the shard's reads. A host that moved between shards would
// serve one shard's tiles from another's cache.
func rekorIngressTargets(cr *pqcv1alpha1.SecureSignPQC, records []logRecord, writer int32) []ingressTarget {
	tgts := []ingressTarget{{
		spec: cr.Spec.Rekor.Ingress.IngressSpec, field: "spec.rekor.ingress",
		name: RekorName(cr.Name), service: RekorShardName(cr.Name, writer), paths: []string{rekorEntriesPath},
		domain: cr.Spec.Rekor.Ingress.Domain, domainField: "spec.rekor.ingress.domain",
		labels: rekorLabels(cr, writer), condition: pqcv1alpha1.ConditionRekorIngressReady, tlsRequired: true,
	}}
	for _, l := range slices.Backward(records) {
		if !l.external(cr) {
			continue
		}
		tgts = append(tgts, ingressTarget{
			spec: cr.Spec.Rekor.Ingress.IngressSpec, field: "spec.rekor.ingress",
			name: RekorShardName(cr.Name, l.shard), service: RekorShardName(cr.Name, l.shard), host: l.origin,
			labels: rekorLabels(cr, l.shard), condition: pqcv1alpha1.ConditionRekorIngressReady, tlsRequired: true,
		})
	}
	return tgts
}

// shardPlan is the shard spec.rekor.shard asks for and the newest shard
// to run: the one asked for, unless a rotation holds it.
type shardPlan struct {
	want, newest int32
	held         bool
}

// planShards starts the shard asked for unless an earlier rotation still
// has a shard to freeze.
func planShards(records []logRecord, want int32) shardPlan {
	if len(records) == 0 {
		return shardPlan{want: want, newest: want}
	}
	p := shardPlan{want: want, newest: records[0].shard}
	if want > p.newest {
		if openShards(records) > 1 {
			p.held = true
		} else {
			p.newest = want
		}
	}
	return p
}

func openShards(records []logRecord) int {
	n := 0
	for _, l := range records {
		if !l.frozen() {
			n++
		}
	}
	return n
}

// reconcileRekor converges the identity log and reports the rollout of
// the shard that accepts entries and the log's Ingresses. The trusted root
// lists a shard before its server starts, so no entry is written to a log
// clients cannot verify. A new shard takes entries once it is available;
// the shard before it then stops its writer, serving reads only, and is
// frozen: its validity ends and its last checkpoint is signed at that end.
func (r *SecureSignPQCReconciler) reconcileRekor(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, profile *versions.Profile) (rollout, []ingressTarget, error) {
	image, err := profile.Image(versions.ImageRekor)
	if err != nil {
		return rollout{}, nil, err
	}
	nginxImage, err := profile.Image(versions.ImageNginx)
	if err != nil {
		return rollout{}, nil, err
	}
	fips, err := fipsMode(cr)
	if err != nil {
		return rollout{}, nil, err
	}
	records, err := r.listLogRecords(ctx, cr)
	if err != nil {
		return rollout{}, nil, err
	}
	plan := planShards(records, max(cr.Spec.Rekor.Shard, 1))
	// A shard that is not frozen keeps its key; only a shard without a
	// record gets a new one. A frozen shard signs nothing more.
	type shardKey struct {
		secret string
		key    *mldsa.PrivateKey
	}
	keys := map[int32]shardKey{}
	open := []int32{plan.newest}
	for _, l := range records {
		if !l.frozen() {
			open = append(open, l.shard)
		}
	}
	for _, shard := range open {
		if _, ok := keys[shard]; ok {
			continue
		}
		secret, k, err := r.ensureLogKey(ctx, cr, shard)
		if err != nil {
			return rollout{}, nil, err
		}
		keys[shard] = shardKey{secret.Name, k}
	}
	if records, err = r.ensureLogRecord(ctx, cr, plan.newest, keys[plan.newest].key); err != nil {
		return rollout{}, nil, err
	}
	if err := r.publishTrustedRoot(ctx, cr, logRecords(records), listsLogs(records),
		fmt.Sprintf("Rekor shard %d", plan.newest)); err != nil {
		return rollout{}, nil, err
	}
	oidc, err := r.applyRekorConfig(ctx, cr)
	if err != nil {
		return rollout{}, nil, err
	}

	newest := records[0]
	if err := r.applyShard(ctx, cr, newest, keys[newest.shard].secret, image, nginxImage, fips, false, oidc); err != nil {
		return rollout{}, nil, err
	}
	ro, err := r.shardRollout(ctx, cr, newest.shard, image)
	if err != nil {
		return rollout{}, nil, err
	}
	writer := newest
	if !ro.available {
		if i := slices.IndexFunc(records[1:], func(l logRecord) bool { return !l.frozen() }); i >= 0 {
			writer = records[1+i]
		}
	}
	froze := false
	for _, l := range records[1:] {
		frozen := l.shard != writer.shard
		if frozen && !l.frozen() {
			stopped, err := r.writerStopped(ctx, cr, l.shard, nginxImage)
			if err != nil {
				return rollout{}, nil, err
			}
			// Freezing before the apply rolls a new pod onto the final
			// checkpoint; the kubelet would mount it in the running pod only
			// at its next sync, up to a minute or so later.
			if stopped {
				if l, err = r.freezeLogRecord(ctx, cr, l, keys[l.shard].key); err != nil {
					return rollout{}, nil, err
				}
				froze = true
			}
		}
		if err := r.applyShard(ctx, cr, l, keys[l.shard].secret, image, nginxImage, fips, frozen, oidc); err != nil {
			return rollout{}, nil, err
		}
	}
	if froze {
		if records, err = r.listLogRecords(ctx, cr); err != nil {
			return rollout{}, nil, err
		}
		if err := r.publishTrustedRoot(ctx, cr, logRecords(records), listsLogs(records),
			"the end of the frozen Rekor shards"); err != nil {
			return rollout{}, nil, err
		}
	}
	if writer.shard != newest.shard {
		if ro, err = r.shardRollout(ctx, cr, writer.shard, image); err != nil {
			return rollout{}, nil, err
		}
	}

	setRekorShards(cr, records, writer.shard, ro.available)
	r.setShardRotation(cr, plan, records, writer.shard)
	if ro.available {
		cr.Status.Rekor.URL = "http://" + rekorServiceHost(cr, writer.shard)
		logf.FromContext(ctx).V(1).Info("identity log available", "shard", writer.shard, "origin", writer.origin)
	}
	return ro, rekorIngressTargets(cr, records, writer.shard), nil
}

// applyRekorConfig applies the configuration the shards mount, with the
// issuers the one taking entries reads.
func (r *SecureSignPQCReconciler) applyRekorConfig(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC) (oidcConfig, error) {
	oidc, err := loadOIDCConfig("spec.oidc.issuers", cr.Spec.OIDC.Issuers, cr.Spec.OIDC.CIProviders)
	if err != nil {
		return oidcConfig{}, err
	}
	return oidc, r.Apply(ctx, rekorConfigMap(cr, oidc), client.FieldOwner(FieldOwner), client.ForceOwnership)
}

// applyShard applies a shard's volume, Service and Deployment.
func (r *SecureSignPQCReconciler) applyShard(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, l logRecord, keySecret, image, nginxImage, fips string, frozen bool, oidc oidcConfig) error {
	if err := r.Apply(ctx, rekorPVC(cr, l.shard), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		if apierrors.IsInvalid(err) {
			return &blockedError{
				reason: "InvalidStorage",
				msg:    fmt.Sprintf("the Rekor PersistentVolumeClaim was refused; spec.rekor.storage.size cannot be lowered, and can be raised only where the storage class allows expansion: %v", err),
			}
		}
		return err
	}
	if err := r.Apply(ctx, rekorService(cr, l.shard), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return err
	}
	d, err := rekorDeployment(cr, l, keySecret, image, nginxImage, fips, frozen, oidc)
	if err != nil {
		return err
	}
	if err := r.Apply(ctx, d, client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		if apierrors.IsInvalid(err) {
			return &blockedError{
				reason: reasonInvalidPodOptions,
				msg:    fmt.Sprintf("the Rekor Deployment was refused; check spec.rekor's resources and scheduling fields: %v", err),
			}
		}
		return err
	}
	return nil
}

// shardRollout reports a shard Deployment's rollout, naming a volume that
// is not bound yet.
func (r *SecureSignPQCReconciler) shardRollout(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, shard int32, image string) (rollout, error) {
	key := types.NamespacedName{Namespace: cr.Namespace, Name: RekorShardName(cr.Name, shard)}
	var live appsv1.Deployment
	if err := r.APIReader.Get(ctx, key, &live); err != nil {
		return rollout{}, err
	}
	ro := deploymentRollout(&live, image)
	if !ro.available && ro.reason == "" {
		var pvc corev1.PersistentVolumeClaim
		if err := r.APIReader.Get(ctx, key, &pvc); err != nil {
			return rollout{}, err
		}
		if pvc.Status.Phase == corev1.ClaimPending {
			ro.reason, ro.message = "StoragePending", fmt.Sprintf("PersistentVolumeClaim %s is Pending", pvc.Name)
		}
	}
	return ro, nil
}

// writerStopped reports whether a shard runs nginx alone on every replica:
// the Recreate strategy stops rekor-server before the frozen pod starts.
func (r *SecureSignPQCReconciler) writerStopped(ctx context.Context, cr *pqcv1alpha1.SecureSignPQC, shard int32, nginxImage string) (bool, error) {
	var live appsv1.Deployment
	if err := r.APIReader.Get(ctx, types.NamespacedName{Namespace: cr.Namespace, Name: RekorShardName(cr.Name, shard)}, &live); err != nil {
		return false, err
	}
	return len(live.Spec.Template.Spec.Containers) == 1 && deploymentAvailable(&live, nginxImage), nil
}

// setRekorShards records the shards in status. The shard that accepts
// entries is Pending until it first does; a shard being frozen stays
// Active until its writer has stopped.
func setRekorShards(cr *pqcv1alpha1.SecureSignPQC, records []logRecord, writer int32, available bool) {
	wasActive := map[int32]bool{}
	for _, s := range cr.Status.Rekor.Shards {
		wasActive[s.Shard] = s.Stage == pqcv1alpha1.ShardActive
	}
	shards := make([]pqcv1alpha1.ShardStatus, 0, len(records))
	for _, l := range records {
		stage := pqcv1alpha1.ShardPending
		switch {
		case l.frozen():
			stage = pqcv1alpha1.ShardFrozen
		case l.shard == writer && (available || wasActive[l.shard]), l.shard < writer:
			stage = pqcv1alpha1.ShardActive
		}
		s := pqcv1alpha1.ShardStatus{
			Shard:     l.shard,
			URL:       l.url(),
			Origin:    l.origin,
			LogID:     base64.StdEncoding.EncodeToString(l.logID),
			Algorithm: pki.LogAlgorithm,
			ValidFrom: metav1.NewTime(l.validFrom),
			Stage:     stage,
		}
		if l.frozen() {
			s.ValidTo = new(metav1.NewTime(l.validTo))
		}
		shards = append(shards, s)
	}
	cr.Status.Rekor.Shards = shards
}

// setShardRotation sets the RekorShardRotation condition, recording an
// event when a raise starts to wait for the rotation in progress.
func (r *SecureSignPQCReconciler) setShardRotation(cr *pqcv1alpha1.SecureSignPQC, p shardPlan, records []logRecord, writer int32) {
	newest := records[0].shard
	cond := metav1.Condition{Type: pqcv1alpha1.ConditionRekorShardRotation, Status: metav1.ConditionFalse, Reason: reasonNoRotation,
		Message: fmt.Sprintf("Rekor shard %d is the only shard that is not frozen", newest)}
	switch {
	case p.held:
		cond.Status, cond.Reason = metav1.ConditionTrue, reasonRotationHeld
		cond.Message = fmt.Sprintf("Rekor shard %d waits for the rotation to shard %d to finish", p.want, newest)
	case writer != newest:
		cond.Status, cond.Reason = metav1.ConditionTrue, reasonRollingOut
		cond.Message = fmt.Sprintf("Rekor shard %d is rolling out; shard %d freezes once it accepts entries", newest, writer)
	case openShards(records) > 1:
		cond.Status, cond.Reason = metav1.ConditionTrue, reasonRollingOut
		cond.Message = fmt.Sprintf("Rekor shard %d accepts entries; the shard before it freezes once its writer stops", newest)
	}
	if old := meta.FindStatusCondition(cr.Status.Conditions, cond.Type); cond.Reason == reasonRotationHeld && (old == nil || old.Reason != cond.Reason) && r.Recorder != nil {
		r.Recorder.Eventf(cr, nil, corev1.EventTypeWarning, cond.Reason, "RotateShard", "%s", cond.Message)
	}
	setCondition(cr, cond)
}
