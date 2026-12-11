#!/usr/bin/env bash
# promote-alpha.sh <catalog-repo>
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <catalog-repo>" >&2; exit 2; }
catalog_repo="$(cd "$1" && pwd)"
repo="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
source "$(cd "${CI_DIR:-${repo}/../ci}" && pwd)/hack/org.sh"
registry="${REGISTRY_HOST:-localhost:5001}"
package=secure-sign-pqc-operator
channel=alpha
env_file="${repo}/dist/alpha.env"
fbc="${repo}/dist/catalog/configs/${package}/catalog.json"

get() { sed -n "s/^$1=//p" "${env_file}"; }
catalog_image="$(get CATALOG_IMAGE)"
csv="$(get CSV)"
commit="$(get OPERATOR_COMMIT)"
[ -n "${catalog_image}" ] && [ -n "${csv}" ] && [ -n "${commit}" ] && grep -q '^PREVIOUS_CATALOG=' "${env_file}" ||
  { echo "${env_file} is not from publish-alpha.sh --merge" >&2; exit 1; }
previous="$(get PREVIOUS_CATALOG)"
case "${catalog_image}" in
  "${registry}/${gh_org}/pqc-catalog@sha256:"*) ;;
  *) echo "catalog ${catalog_image} is not a pqc-catalog digest in ${registry}" >&2; exit 1 ;;
esac
[ -z "$(git -C "${catalog_repo}" status --porcelain)" ] ||
  { echo "${catalog_repo} has uncommitted changes" >&2; exit 1; }

crane_args=()
case "${registry}" in localhost:*) crane_args=(--insecure) ;; esac
# The alpha must still be what the candidate was built to follow, or the candidate would drop a newer head
# from the upgrade graph. A promote run again finds the alpha already at the candidate, and only records it.
now="$(crane digest "${crane_args[@]}" "${registry}/${gh_org}/pqc-catalog:${channel}" 2>/dev/null || true)"
if [ "${now}" = "${catalog_image##*@}" ]; then
  echo "pqc-catalog:${channel} is already ${csv}"
elif [ -n "${previous}" ]; then
  [ "${now}" = "${previous}" ] ||
    { echo "pqc-catalog:${channel} moved to ${now:-nothing} since ${csv} was built to follow ${previous}; publish again" >&2; exit 1; }
elif [ -f "${catalog_repo}/${channel}/head.env" ]; then
  echo "${csv} was built as the first alpha, but ${catalog_repo} now records $(sed -n 's/^CSV=//p' "${catalog_repo}/${channel}/head.env"); publish again" >&2
  exit 1
fi
# A promotion on another runner than the publish takes the catalog from the image it publishes.
if [ ! -f "${fbc}" ]; then
  mkdir -p "$(dirname "${fbc}")"
  crane export "${crane_args[@]}" "${catalog_image}" - | tar -xOf - "configs/${package}/catalog.json" >"${fbc}"
  [ -s "${fbc}" ] || { echo "${catalog_image} has no configs/${package}/catalog.json" >&2; exit 1; }
fi
[ "${now}" = "${catalog_image##*@}" ] || crane tag "${crane_args[@]}" "${catalog_image}" "${channel}"
published="$(crane digest "${crane_args[@]}" "${registry}/${gh_org}/pqc-catalog:${channel}")"
[ "${catalog_image##*@}" = "${published}" ] ||
  { echo "pqc-catalog:${channel} is ${published}, not ${catalog_image##*@}" >&2; exit 1; }

mkdir -p "${catalog_repo}/${channel}"
cp "${fbc}" "${catalog_repo}/${channel}/catalog.json"
grep -E '^(OPERATOR_IMAGE|BUNDLE_IMAGE|CATALOG_IMAGE|CSV|PREVIOUS_CSV|BASE_CSV|OPERATOR_COMMIT)=' "${env_file}" \
  >"${catalog_repo}/${channel}/head.env"
git -C "${catalog_repo}" add "${channel}"
git -C "${catalog_repo}" diff --cached --quiet || git -C "${catalog_repo}" commit -q -m "${channel}: ${csv}"
echo "pqc-catalog:${channel} is ${csv} (${catalog_image}); recorded in ${catalog_repo} $(git -C "${catalog_repo}" rev-parse --short HEAD)"
