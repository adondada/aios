#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/model.env
source "${project_root}/config/model.env"

cache_dir="${AIOS_MODEL_CACHE_DIR:-${project_root}/cache/models}"
destination="${cache_dir}/${AIOS_MODEL_FILENAME}"
partial="${destination}.part"

verify_model() {
  local path="$1"
  local size
  size="$(stat --format='%s' "${path}")"
  if [[ "${size}" != "${AIOS_MODEL_SIZE}" ]]; then
    echo "model size mismatch: expected ${AIOS_MODEL_SIZE}, got ${size}" >&2
    return 1
  fi
  printf '%s  %s\n' "${AIOS_MODEL_SHA256}" "${path}" | sha256sum --check --status
}

mkdir -p -- "${cache_dir}"
if [[ -f "${destination}" ]]; then
  if ! verify_model "${destination}"; then
    echo "cached model failed verification: ${destination}" >&2
    exit 1
  fi
  echo "Verified cached model: ${destination}"
  exit 0
fi

if ! command -v curl >/dev/null; then
  echo "curl is required to fetch the pinned model" >&2
  exit 1
fi

rm -f -- "${partial}"
trap 'rm -f -- "${partial}"' EXIT
curl \
  --fail \
  --location \
  --proto '=https' \
  --tlsv1.2 \
  --retry 3 \
  --retry-all-errors \
  --connect-timeout 20 \
  --max-time 1800 \
  --output "${partial}" \
  "${AIOS_MODEL_URL}"

if ! verify_model "${partial}"; then
  echo "downloaded model failed pinned size or SHA-256 verification" >&2
  exit 1
fi
mv -- "${partial}" "${destination}"
trap - EXIT
echo "Fetched and verified model: ${destination}"
