#!/usr/bin/env bash
set -euo pipefail

mode="${1:-}"
if [[ "${mode}" != "bios" && "${mode}" != "uefi" ]]; then
  echo "usage: $0 bios|uefi [path-to.iso]" >&2
  exit 2
fi

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/build.env
source "${project_root}/config/build.env"
iso="${2:-$(find "${project_root}/out" -maxdepth 1 -type f -name 'aios-*.iso' -print -quit)}"
if [[ -z "${iso}" || ! -r "${iso}" ]]; then
  echo "no readable AI OS ISO found; run make iso first" >&2
  exit 1
fi
iso="$(realpath "${iso}")"
image="${AIOS_BUILDER_IMAGE}"

docker run --rm \
  --device /dev/kvm:/dev/kvm \
  -e AIOS_ARCHIVE_DATE="${AIOS_ARCHIVE_DATE}" \
  -e AIOS_SMOKE_MODE="${mode}" \
  -e AIOS_ISO="/work/${iso#"${project_root}"/}" \
  -v "${project_root}:/work" \
  -w /work \
  "${image}" \
  bash -lc 'printf "Server = https://archive.archlinux.org/repos/%s/\$repo/os/\$arch\n" "${AIOS_ARCHIVE_DATE}" > /etc/pacman.d/mirrorlist && pacman -Syy --noconfirm --needed qemu-system-x86 qemu-system-x86-firmware edk2-ovmf socat >/dev/null && scripts/smoke-iso-in-container.sh'
