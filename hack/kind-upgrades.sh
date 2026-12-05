#!/usr/bin/env bash
# kind-upgrades.sh VERSION... runs the upgrade test on a kind cluster of each Kubernetes minor VERSION.
# default is ci's own cluster, on its newest node, which is kept afterwards.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
ci="$(cd "${CI_DIR:-${repo}/../ci}" && pwd)"
parallel="${KIND_PARALLEL:-1}"

# one VERSION runs the upgrade test on its cluster, a fresh one but for default.
one() {
  local v="$1" c="sealhouse-${1//./-}" kc ok=0
  kc="${ci}/.state/${c}.kubeconfig"
  if [ "${v}" = default ]; then
    v="" c=sealhouse kc="${ci}/.state/kind.kubeconfig"
  else
    kind delete cluster --name "${c}" >/dev/null 2>&1 || true
  fi
  if KIND_VERSION="${v}" KUBECONFIG="${kc}" "${ci}/hack/cluster-up.sh" &&
    KUBECONFIG="${kc}" KUBE_CONTEXT="kind-${c}" "${ci}/hack/test-arbitrary-uid.sh" &&
    make -C "${repo}" --no-print-directory upgrade-run E2E_KUBECONFIG="${kc}" E2E_CONTEXT="kind-${c}"; then
    ok=1
  fi
  if [ "${c}" != sealhouse ]; then
    kind delete cluster --name "${c}" >/dev/null 2>&1 || true
    rm -f "${kc}"
  fi
  [ "${ok}" -eq 1 ] || { echo "kind ${1} failed; alpha is unchanged" >&2; return 1; }
}

if [ "${parallel}" -le 1 ]; then
  for v in "$@"; do
    echo "== kind ${v}"
    one "${v}"
  done
  exit 0
fi

logs="$(mktemp -d)"
trap 'rm -rf "${logs}"' EXIT
failed=0 running=0
for v in "$@"; do
  if [ "${running}" -ge "${parallel}" ]; then
    wait -n || failed=1
    running=$((running - 1))
  fi
  one "${v}" >"${logs}/${v}.log" 2>&1 &
  running=$((running + 1))
done
while [ "${running}" -gt 0 ]; do
  wait -n || failed=1
  running=$((running - 1))
done
for v in "$@"; do
  echo "== kind ${v}"
  cat "${logs}/${v}.log"
done
exit "${failed}"
