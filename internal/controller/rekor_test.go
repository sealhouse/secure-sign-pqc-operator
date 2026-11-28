package controller

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/encoding/protojson"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/utils/ptr"

	pqcv1alpha1 "github.com/sealhouse/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/sealhouse/secure-sign-pqc-operator/internal/pki"
)

func TestLabelName(t *testing.T) {
	if got := labelName("demo", "-rekor-1"); got != "demo-rekor-1" {
		t.Errorf("short name %q, want it unchanged", got)
	}
	long := strings.Repeat("a", 59)
	other := strings.Repeat("a", 58) + "b"
	for _, suffix := range []string{"-rekor", "-rekor-1", "-rekor-12345"} {
		got := labelName(long, suffix)
		if errs := validation.IsDNS1035Label(got); len(errs) > 0 {
			t.Errorf("%s: %q is not a DNS label: %v", suffix, got, errs)
		}
		if !strings.HasSuffix(got, suffix) {
			t.Errorf("%q does not end in %s", got, suffix)
		}
		if labelName(other, suffix) == got {
			t.Errorf("%s: two instance names share %q", suffix, got)
		}
		if labelName(long, suffix) != got {
			t.Errorf("%s: name is not stable", suffix)
		}
	}
	if got := labelName(strings.Repeat("a", 59), "-tsa"); got != strings.Repeat("a", 59)+"-tsa" {
		t.Errorf("a name that fits was shortened to %q", got)
	}
}

func testLogRecord(t *testing.T, shard int32, origin string) logRecord {
	t.Helper()
	k, _, err := pki.NewLogKey()
	if err != nil {
		t.Fatal(err)
	}
	return logRecord{shard: shard, origin: origin, pub: k.PublicKey(), validFrom: time.Unix(1_800_000_000, 0), logID: pki.LogID(origin, k.PublicKey())}
}

func TestRekorDeployment(t *testing.T) {
	cr := testInstance()
	rec := testLogRecord(t, 1, "demo-rekor-1.ns.svc")
	d, err := rekorDeployment(cr, rec, "demo-rekor-key-1", "rekor@sha256:1", "nginx@sha256:2", "on")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"runAsUser", "runAsGroup", "fsGroup", "supplementalGroups"} {
		if strings.Contains(string(raw), `"`+field+`"`) {
			t.Errorf("rendered Deployment sets %s", field)
		}
	}
	if *d.Spec.Replicas != 1 || *d.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType {
		t.Errorf("replicas %d strategy %s: two writers would share the log", *d.Spec.Replicas, *d.Spec.Strategy.Type)
	}
	pod := d.Spec.Template.Spec
	if ptr.Deref(pod.AutomountServiceAccountToken, true) || !ptr.Deref(pod.SecurityContext.RunAsNonRoot, false) {
		t.Error("pod mounts a token or may run as root")
	}
	if len(pod.Containers) != 2 || *pod.Containers[0].Image != "rekor@sha256:1" || *pod.Containers[1].Image != "nginx@sha256:2" {
		t.Fatalf("containers %v", pod.Containers)
	}
	for _, c := range pod.Containers {
		sc := c.SecurityContext
		if ptr.Deref(sc.AllowPrivilegeEscalation, true) || !ptr.Deref(sc.ReadOnlyRootFilesystem, false) ||
			!slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) {
			t.Errorf("%s is not restricted", *c.Name)
		}
	}
	server := pod.Containers[0]
	for _, want := range []string{"serve-identity", "--hostname=demo-rekor-1.ns.svc", "--persistent-antispam", "--http-address="} {
		if !slices.Contains(server.Args, want) {
			t.Errorf("server args %v missing %s", server.Args, want)
		}
	}
	if !slices.ContainsFunc(server.Env, func(e corev1ac.EnvVarApplyConfiguration) bool {
		return *e.Name == "GODEBUG" && *e.Value == "fips140=on"
	}) {
		t.Error("server does not get the FIPS mode")
	}
	for _, m := range pod.Containers[1].VolumeMounts {
		if *m.Name == "data" && !ptr.Deref(m.ReadOnly, false) {
			t.Error("nginx mounts the log read-write")
		}
	}
	for _, v := range pod.Volumes {
		if v.Secret != nil && (len(v.Secret.Items) != 1 || *v.Secret.Items[0].Key != pki.KeyPEM) {
			t.Errorf("key volume items %v", v.Secret.Items)
		}
	}
}

func TestRekorPodOptionsApplyToServer(t *testing.T) {
	cr := testInstance()
	cr.Spec.Rekor.NodeSelector = map[string]string{"disk": "ssd"}
	cr.Spec.Rekor.Resources = &pqcv1alpha1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resourceQuantity("2Gi")}}
	d, err := rekorDeployment(cr, testLogRecord(t, 1, "o"), "k", "r@sha256:1", "n@sha256:2", "auto")
	if err != nil {
		t.Fatal(err)
	}
	pod := d.Spec.Template.Spec
	if pod.NodeSelector["disk"] != "ssd" {
		t.Error("nodeSelector not applied")
	}
	if got := (*pod.Containers[0].Resources.Limits)[corev1.ResourceMemory]; got.String() != "2Gi" {
		t.Errorf("server memory limit %s", got.String())
	}
	if got := (*pod.Containers[1].Resources.Limits)[corev1.ResourceMemory]; got.String() != "64Mi" {
		t.Errorf("nginx memory limit %s, want its own", got.String())
	}
}

func TestRekorNginxConf(t *testing.T) {
	for _, want := range []string{
		"root " + rekorLogDir + ";",
		`location ~ /\. {`,
		"proxy_pass http://127.0.0.1:3000;",
		"listen 8080;",
		"pid /tmp/nginx.pid;",
	} {
		if !strings.Contains(rekorNginxConf, want) {
			t.Errorf("nginx.conf lacks %q", want)
		}
	}
}

func TestRekorPVC(t *testing.T) {
	cr := testInstance()
	cr.Spec.Rekor.Storage = pqcv1alpha1.RekorStorage{Size: new(resourceQuantity("20Gi")), StorageClassName: "fast"}
	p := rekorPVC(cr, 1)
	if len(p.OwnerReferences) != 0 {
		t.Error("the log's volume has an owner")
	}
	if got := (*p.Spec.Resources.Requests)[corev1.ResourceStorage]; got.String() != "20Gi" {
		t.Errorf("size %s", got.String())
	}
	if ptr.Deref(p.Spec.StorageClassName, "") != "fast" {
		t.Errorf("class %v", p.Spec.StorageClassName)
	}
	cr.Spec.Rekor.Storage = pqcv1alpha1.RekorStorage{}
	if p := rekorPVC(cr, 1); p.Spec.StorageClassName != nil {
		t.Error("a class was set where the cluster default should apply")
	}
}

func TestLogRecordsInTrustedRoot(t *testing.T) {
	cr := testInstance()
	older, newer := testLogRecord(t, 1, "demo-rekor-1.ns.svc"), testLogRecord(t, 2, "demo-rekor-2.ns.svc")
	raw, err := trustedRoot(cr, []rootPart{logRecords{newer, older}})
	if err != nil {
		t.Fatal(err)
	}
	var tr prototrustroot.TrustedRoot
	if err := protojson.Unmarshal(raw, &tr); err != nil {
		t.Fatal(err)
	}
	logs := tr.GetTlogs()
	if len(logs) != 2 {
		t.Fatalf("%d logs", len(logs))
	}
	for i, rec := range []logRecord{older, newer} {
		l := logs[i]
		der, _ := x509.MarshalPKIXPublicKey(rec.pub)
		if l.GetBaseUrl() != "http://"+rec.origin || !bytes.Equal(l.GetLogId().GetKeyId(), rec.logID) ||
			!bytes.Equal(l.GetPublicKey().GetRawBytes(), der) ||
			l.GetPublicKey().GetKeyDetails() != protocommon.PublicKeyDetails_ML_DSA_44 ||
			l.GetHashAlgorithm() != protocommon.HashAlgorithm_SHA2_256 {
			t.Errorf("log %d: %v", i, l)
		}
		if !l.GetPublicKey().GetValidFor().GetStart().AsTime().Equal(rec.validFrom) {
			t.Errorf("log %d starts %v, want %v", i, l.GetPublicKey().GetValidFor().GetStart().AsTime(), rec.validFrom)
		}
	}
	if !listsLog(newer.logID)(&tr) || listsLog([]byte("other"))(&tr) {
		t.Error("listsLog")
	}
}

func TestSetRekorShards(t *testing.T) {
	cr := testInstance()
	rec := testLogRecord(t, 1, "o")
	setRekorShards(cr, []logRecord{rec}, false)
	if s := cr.Status.Rekor.Shards; len(s) != 1 || s[0].Stage != pqcv1alpha1.KeyPending {
		t.Fatalf("before rollout %+v", s)
	}
	setRekorShards(cr, []logRecord{rec}, true)
	if s := cr.Status.Rekor.Shards[0]; s.Stage != pqcv1alpha1.KeyActive || s.URL != "http://o" || s.Algorithm != pqcv1alpha1.MLDSA44 {
		t.Fatalf("available %+v", s)
	}
	setRekorShards(cr, []logRecord{rec}, false)
	if s := cr.Status.Rekor.Shards[0]; s.Stage != pqcv1alpha1.KeyActive {
		t.Errorf("a restarting shard went back to %s", s.Stage)
	}
}
