package controller

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"google.golang.org/protobuf/encoding/protojson"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/utils/ptr"

	pqcv1alpha1 "github.com/securesign-pqc/secure-sign-pqc-operator/api/v1alpha1"
	"github.com/securesign-pqc/secure-sign-pqc-operator/internal/pki"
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
	return logRecord{
		shard: shard, name: RekorLogName("demo", shard), origin: origin, baseURL: "http://" + origin,
		pub: k.PublicKey(), validFrom: time.Unix(1_800_000_000, 0), logID: pki.LogID(origin, k.PublicKey()),
	}
}

func TestRekorDeployment(t *testing.T) {
	cr := testInstance()
	rec := testLogRecord(t, 1, "demo-rekor-1.ns.svc")
	d, err := rekorDeployment(cr, rec, "demo-rekor-key-1", "rekor@sha256:1", "nginx@sha256:2", "on", false, oidcConfig{file: rekorNoIssuers})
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

// A frozen shard runs nginx alone, with no key, serving its final
// checkpoint from its log record.
func TestRekorFrozenDeployment(t *testing.T) {
	cr := testInstance()
	cr.Spec.Rekor.NodeSelector = map[string]string{"disk": "ssd"}
	rec := testLogRecord(t, 1, "demo-rekor-1.ns.svc")
	d, err := rekorDeployment(cr, rec, "demo-rekor-key-1", "rekor@sha256:1", "nginx@sha256:2", "on", true, oidcConfig{file: rekorNoIssuers})
	if err != nil {
		t.Fatal(err)
	}
	pod := d.Spec.Template.Spec
	if len(pod.Containers) != 1 || *pod.Containers[0].Image != "nginx@sha256:2" {
		t.Fatalf("containers %v, want nginx alone", pod.Containers)
	}
	if args := pod.Containers[0].Args; !slices.Contains(args, rekorConfigPath+"/"+rekorNginxFrozenConfKey) {
		t.Errorf("nginx args %v, want the frozen configuration", args)
	}
	if pod.NodeSelector["disk"] != "ssd" {
		t.Error("nodeSelector not applied")
	}
	var record bool
	for _, v := range pod.Volumes {
		if v.Secret != nil {
			t.Errorf("frozen shard mounts Secret %s", *v.Secret.SecretName)
		}
		if c := v.ConfigMap; c != nil && *c.Name == rec.name {
			record = ptr.Deref(c.Optional, false) && len(c.Items) == 1 && *c.Items[0].Key == logCheckpointKey
		}
	}
	if !record {
		t.Errorf("volumes %v: want the log record's checkpoint, optional until it is signed", pod.Volumes)
	}
	for _, m := range pod.Containers[0].VolumeMounts {
		if !ptr.Deref(m.ReadOnly, false) && *m.Name != "nginx-tmp" {
			t.Errorf("frozen nginx mounts %s read-write", *m.Name)
		}
	}
}

// Until its record has the final checkpoint, a frozen shard's pod replaces
// the writer's with Recreate. The final checkpoint then rolls a new pod onto
// the old pod's node, where the volume is attached, before the old pod stops.
func TestRekorFrozenDeploymentRollsOntoFinalCheckpoint(t *testing.T) {
	cr := testInstance()
	cr.Spec.Rekor.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "disk", Operator: corev1.NodeSelectorOpIn, Values: []string{"ssd"}}},
		}}},
	}}
	rec := testLogRecord(t, 1, "demo-rekor-1.ns.svc")
	render := func(rec logRecord) *appsv1ac.DeploymentApplyConfiguration {
		t.Helper()
		d, err := rekorDeployment(cr, rec, "k", "r@sha256:1", "n@sha256:2", "on", true, oidcConfig{file: rekorNoIssuers})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	stopping := render(rec)
	if *stopping.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType || stopping.Spec.Template.Spec.Affinity.PodAffinity != nil {
		t.Errorf("before the freeze: strategy %s, pod affinity %v; the writer must stop first",
			*stopping.Spec.Strategy.Type, stopping.Spec.Template.Spec.Affinity.PodAffinity)
	}

	rec.validTo, rec.checkpoint = time.Unix(1_800_000_100, 0), "final\n"
	frozen := render(rec)
	if s := frozen.Spec.Strategy; *s.Type != appsv1.RollingUpdateDeploymentStrategyType ||
		s.RollingUpdate.MaxUnavailable.IntValue() != 0 || s.RollingUpdate.MaxSurge.IntValue() != 1 {
		t.Errorf("frozen strategy %+v, want a new pod up before the old one stops", s)
	}
	hash := func(d *appsv1ac.DeploymentApplyConfiguration) string {
		return d.Spec.Template.Annotations[RekorConfigHashAnnotation]
	}
	if hash(frozen) == hash(stopping) {
		t.Error("the final checkpoint does not change the template")
	}
	rec.checkpoint = "other\n"
	if hash(render(rec)) == hash(frozen) {
		t.Error("the template does not follow the final checkpoint")
	}
	a := frozen.Spec.Template.Spec.Affinity
	if a.NodeAffinity == nil {
		t.Error("spec.rekor.affinity dropped")
	}
	terms := a.PodAffinity.RequiredDuringSchedulingIgnoredDuringExecution
	if len(terms) != 1 || *terms[0].TopologyKey != corev1.LabelHostname ||
		!maps.Equal(terms[0].LabelSelector.MatchLabels, frozen.Spec.Selector.MatchLabels) {
		t.Errorf("pod affinity %+v, want the shard's pods' node", terms)
	}
}

func TestRekorPodOptionsApplyToServer(t *testing.T) {
	cr := testInstance()
	cr.Spec.Rekor.NodeSelector = map[string]string{"disk": "ssd"}
	cr.Spec.Rekor.Resources = &pqcv1alpha1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resourceQuantity("2Gi")}}
	d, err := rekorDeployment(cr, testLogRecord(t, 1, "o"), "k", "r@sha256:1", "n@sha256:2", "auto", false, oidcConfig{file: rekorNoIssuers})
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
	common := []string{
		"root " + rekorLogDir + ";",
		`location ~ /\. {`,
		"location = /api/v2/checkpoint {",
		"location /api/v2/tile/ {",
		"listen 8080;",
		"pid /tmp/nginx.pid;",
	}
	for _, want := range append(common, "location = /api/v2/log/entries {\n      client_max_body_size 4m;\n      proxy_pass http://127.0.0.1:3000;") {
		if !strings.Contains(rekorNginxConf(false), want) {
			t.Errorf("nginx.conf lacks %q", want)
		}
	}
	frozen := rekorNginxConf(true)
	for _, want := range append(common, "return 405 ", "root "+rekorRecordPath+";", "try_files /checkpoint @volume_checkpoint;") {
		if !strings.Contains(frozen, want) {
			t.Errorf("frozen nginx.conf lacks %q", want)
		}
	}
	if strings.Contains(frozen, "proxy_pass") {
		t.Error("frozen nginx.conf passes requests to a rekor-server it has not got")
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
	if listsLogs([]logRecord{newer, older})(&prototrustroot.TrustedRoot{}) {
		t.Error("listsLogs accepts an empty trusted root")
	}
	older.validTo = time.Unix(1_800_000_600, 0)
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
	if end := logs[0].GetPublicKey().GetValidFor().GetEnd(); end == nil || !end.AsTime().Equal(older.validTo) {
		t.Errorf("frozen log ends %v, want %v", end, older.validTo)
	}
	if logs[1].GetPublicKey().GetValidFor().GetEnd() != nil {
		t.Error("the open log has an end")
	}
	if !listsLogs([]logRecord{newer, older})(&tr) {
		t.Error("listsLogs rejects the trusted root built from the records")
	}
	unfrozen := older
	unfrozen.validTo = time.Time{}
	raw, _ = trustedRoot(cr, []rootPart{logRecords{newer, unfrozen}})
	var open prototrustroot.TrustedRoot
	if err := protojson.Unmarshal(raw, &open); err != nil {
		t.Fatal(err)
	}
	if listsLogs([]logRecord{newer, older})(&open) {
		t.Error("listsLogs accepts a frozen shard listed without its end")
	}
}

func TestDecodeLogRecordValidTo(t *testing.T) {
	k, _, err := pki.NewLogKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pki.EncodePublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{
		Name: "demo-rekor-log-1", Labels: map[string]string{LabelShard: "1"},
		Data: map[string]string{pki.PublicKeyPEM: string(pub), logOriginKey: "o", logValidFromKey: "2027-01-01T00:00:00Z"},
	}
	rec, err := decodeLogRecord(cm)
	if err != nil || rec.frozen() {
		t.Fatalf("open record: %v, frozen %v", err, rec.frozen())
	}
	cm.Data[logValidToKey] = "2027-02-01T00:00:00Z"
	cm.Data[logCheckpointKey] = "final\n"
	if rec, err = decodeLogRecord(cm); err != nil || !rec.validTo.Equal(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)) ||
		rec.checkpoint != "final\n" {
		t.Fatalf("frozen record: %v, valid to %v, checkpoint %q", err, rec.validTo, rec.checkpoint)
	}
	cm.Data[logValidToKey] = "soon"
	if _, err := decodeLogRecord(cm); err == nil {
		t.Error("a malformed valid-to was accepted")
	}
}

func TestDecodeLogRecordURL(t *testing.T) {
	k, _, err := pki.NewLogKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pki.EncodePublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{
		Name: "demo-rekor-log-1", Labels: map[string]string{LabelShard: "1"},
		Data: map[string]string{pki.PublicKeyPEM: string(pub), logOriginKey: "log.example.com", logValidFromKey: "2027-01-01T00:00:00Z"},
	}
	if rec, err := decodeLogRecord(cm); err != nil || rec.url() != "http://log.example.com" {
		t.Fatalf("record without url: %v, url %q", err, rec.url())
	}
	cm.Data[logURLKey] = "https://log.example.com"
	if rec, err := decodeLogRecord(cm); err != nil || rec.url() != "https://log.example.com" {
		t.Fatalf("record with url: %v, url %q", err, rec.url())
	}
	for _, bad := range []string{"https://other.example.com", "https://log.example.com/api", "://"} {
		cm.Data[logURLKey] = bad
		if _, err := decodeLogRecord(cm); err == nil {
			t.Errorf("url %q accepted for origin log.example.com", bad)
		}
	}
}

// The Ingress that takes entries serves no reads; each shard with its own
// host serves its reads there, and a shard with an in-cluster origin gets
// no Ingress.
func TestRekorIngressTargets(t *testing.T) {
	cr := testInstance()
	cr.Spec.Rekor.Ingress.Enabled = true
	internal := testLogRecord(t, 1, rekorServiceHost(cr, 1))
	frozen := testLogRecord(t, 2, "demo-rekor-2-ns.example.com")
	frozen.validTo = time.Unix(1_800_000_600, 0)
	newest := testLogRecord(t, 3, "demo-rekor-3-ns.example.com")
	tgts := rekorIngressTargets(cr, []logRecord{newest, frozen, internal}, 3)
	if len(tgts) != 3 {
		t.Fatalf("%d Ingresses, want the write one and one per external shard", len(tgts))
	}
	if w := tgts[0]; w.name != RekorName(cr.Name) || w.service != RekorShardName(cr.Name, 3) ||
		!slices.Equal(w.paths, []string{rekorEntriesPath}) || w.host != "" {
		t.Errorf("write Ingress %+v", w)
	}
	for i, l := range []logRecord{frozen, newest} {
		tgt := tgts[1+i]
		if tgt.name != RekorShardName(cr.Name, l.shard) || tgt.service != tgt.name || tgt.host != l.origin || len(tgt.paths) != 0 {
			t.Errorf("shard %d Ingress %+v", l.shard, tgt)
		}
	}
	ing := renderIngress(cr, tgts[0], "rekor.example.com", false)
	if paths := ing.Spec.Rules[0].HTTP.Paths; len(paths) != 1 || *paths[0].Path != rekorEntriesPath {
		t.Errorf("write Ingress paths %v", paths)
	}
}

func TestPlanShards(t *testing.T) {
	one, two := testLogRecord(t, 1, "o1"), testLogRecord(t, 2, "o2")
	frozenOne := one
	frozenOne.validTo = time.Unix(1_800_000_600, 0)
	for name, tc := range map[string]struct {
		records []logRecord
		want    int32
		plan    shardPlan
	}{
		"first shard":            {nil, 1, shardPlan{want: 1, newest: 1}},
		"first shard, raised":    {nil, 3, shardPlan{want: 3, newest: 3}},
		"steady":                 {[]logRecord{one}, 1, shardPlan{want: 1, newest: 1}},
		"raise":                  {[]logRecord{one}, 2, shardPlan{want: 2, newest: 2}},
		"raise past a number":    {[]logRecord{one}, 4, shardPlan{want: 4, newest: 4}},
		"rotating":               {[]logRecord{two, one}, 2, shardPlan{want: 2, newest: 2}},
		"raise while rotating":   {[]logRecord{two, one}, 3, shardPlan{want: 3, newest: 2, held: true}},
		"raise after a rotation": {[]logRecord{two, frozenOne}, 3, shardPlan{want: 3, newest: 3}},
	} {
		if got := planShards(tc.records, tc.want); got != tc.plan {
			t.Errorf("%s: %+v, want %+v", name, got, tc.plan)
		}
	}
}

func TestSetRekorShards(t *testing.T) {
	cr := testInstance()
	rec := testLogRecord(t, 1, "o")
	setRekorShards(cr, []logRecord{rec}, 1, false)
	if s := cr.Status.Rekor.Shards; len(s) != 1 || s[0].Stage != pqcv1alpha1.ShardPending {
		t.Fatalf("before rollout %+v", s)
	}
	setRekorShards(cr, []logRecord{rec}, 1, true)
	if s := cr.Status.Rekor.Shards[0]; s.Stage != pqcv1alpha1.ShardActive || s.URL != "http://o" || s.Algorithm != pqcv1alpha1.MLDSA44 {
		t.Fatalf("available %+v", s)
	}
	setRekorShards(cr, []logRecord{rec}, 1, false)
	if s := cr.Status.Rekor.Shards[0]; s.Stage != pqcv1alpha1.ShardActive {
		t.Errorf("a restarting shard went back to %s", s.Stage)
	}

	next := testLogRecord(t, 2, "o2")
	setRekorShards(cr, []logRecord{next, rec}, 1, true)
	if s := cr.Status.Rekor.Shards; s[0].Stage != pqcv1alpha1.ShardPending || s[1].Stage != pqcv1alpha1.ShardActive {
		t.Fatalf("new shard rolling out %+v", s)
	}
	setRekorShards(cr, []logRecord{next, rec}, 2, true)
	if s := cr.Status.Rekor.Shards; s[0].Stage != pqcv1alpha1.ShardActive || s[1].Stage != pqcv1alpha1.ShardActive || s[1].ValidTo != nil {
		t.Fatalf("old shard freezing %+v", s)
	}
	rec.validTo = time.Unix(1_800_000_600, 0)
	setRekorShards(cr, []logRecord{next, rec}, 2, true)
	if s := cr.Status.Rekor.Shards[1]; s.Stage != pqcv1alpha1.ShardFrozen || s.ValidTo == nil || !s.ValidTo.Time.Equal(rec.validTo) {
		t.Errorf("frozen shard %+v", s)
	}
}

func TestSetShardRotation(t *testing.T) {
	one, two := testLogRecord(t, 1, "o1"), testLogRecord(t, 2, "o2")
	frozenOne := one
	frozenOne.validTo = time.Unix(1_800_000_600, 0)
	r := &SecureSignPQCReconciler{}
	for name, tc := range map[string]struct {
		plan    shardPlan
		records []logRecord
		writer  int32
		status  metav1.ConditionStatus
		reason  string
	}{
		"one shard":          {shardPlan{want: 1, newest: 1}, []logRecord{one}, 1, metav1.ConditionFalse, "NoRotation"},
		"new shard starting": {shardPlan{want: 2, newest: 2}, []logRecord{two, one}, 1, metav1.ConditionTrue, "RollingOut"},
		"old shard freezing": {shardPlan{want: 2, newest: 2}, []logRecord{two, one}, 2, metav1.ConditionTrue, "RollingOut"},
		"rotated":            {shardPlan{want: 2, newest: 2}, []logRecord{two, frozenOne}, 2, metav1.ConditionFalse, "NoRotation"},
		"held":               {shardPlan{want: 3, newest: 2, held: true}, []logRecord{two, one}, 2, metav1.ConditionTrue, "RotationHeld"},
	} {
		cr := testInstance()
		r.setShardRotation(cr, tc.plan, tc.records, tc.writer)
		c := meta.FindStatusCondition(cr.Status.Conditions, pqcv1alpha1.ConditionRekorShardRotation)
		if c == nil || c.Status != tc.status || c.Reason != tc.reason {
			t.Errorf("%s: %+v, want %s %s", name, c, tc.status, tc.reason)
		}
	}
}
