#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/build.env
source "${project_root}/config/build.env"

mkdir -p "${project_root}/build/install-smoke"
exec 9>"${project_root}/build/install-smoke/run.lock"
if ! flock --nonblock 9; then
  echo "another destructive install smoke is already using build/install-smoke" >&2
  exit 1
fi

nonce="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
if [[ ! "${nonce}" =~ ^[0-9a-f]{32}$ ]]; then
  echo "could not generate per-run destructive-test arming material" >&2
  exit 1
fi
marker="AIOS_E2E_${nonce}"
serial="AE${nonce:0:16}"

cleanup_armed_image() {
  local status=$?
  docker run --rm \
    -v "${project_root}:/work" \
    "${AIOS_BUILDER_IMAGE}" \
    rm -rf -- \
      /work/build/profile-install-smoke \
      /work/build/install-smoke/iso \
      /work/build/install-smoke/work \
    >/dev/null 2>&1 || true
  if [[ -e "${project_root}/build/profile-install-smoke" \
    || -e "${project_root}/build/install-smoke/iso" \
    || -e "${project_root}/build/install-smoke/work" ]]; then
    echo "failed to remove the armed destructive-test image" >&2
    status=1
  fi
  trap - EXIT
  exit "${status}"
}
trap cleanup_armed_image EXIT

mkdir -p \
  "${project_root}/artifacts" \
  "${project_root}/build/install-smoke" \
  "${project_root}/cache/pacman"
"${project_root}/scripts/fetch-model.sh"
find "${project_root}/cache/pacman" -mindepth 1 -maxdepth 1 \
  -type d -name 'download-*' -exec rm -rf -- {} +
chmod 0777 "${project_root}/cache/pacman"

docker run --rm --privileged \
  -e AIOS_ARCHIVE_DATE="${AIOS_ARCHIVE_DATE}" \
  -e AIOS_ARCHISO_VERSION="${AIOS_ARCHISO_VERSION}" \
  -e AIOS_E2E_MARKER="${marker}" \
  -e AIOS_E2E_SERIAL="${serial}" \
  -e AIOS_INSTALL_E2E=1 \
  -e AIOS_PROFILE_DIR=/work/build/profile-install-smoke \
  -e AIOS_VERIFY_INSTALL_E2E=1 \
  -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-${AIOS_SOURCE_DATE_EPOCH}}" \
  -v "${project_root}:/work" \
  -v "${project_root}/cache/pacman:/var/cache/pacman/pkg" \
  -w /work \
  "${AIOS_BUILDER_IMAGE}" \
  bash -lc '
    printf "Server = https://archive.archlinux.org/repos/%s/\$repo/os/\$arch\n" \
      "${AIOS_ARCHIVE_DATE}" > /etc/pacman.d/mirrorlist
    pacman -Syyuu --noconfirm --needed archiso >/tmp/aios-install-smoke-pacman.log
    test "$(pacman -Q archiso)" = "archiso ${AIOS_ARCHISO_VERSION}"
    scripts/prepare-profile.sh
    rm -rf build/install-smoke/work build/install-smoke/iso
    mkdir -p build/install-smoke/iso
    mkarchiso -v \
      -w build/install-smoke/work \
      -o build/install-smoke/iso \
      build/profile-install-smoke
    scripts/verify-airootfs.sh build/install-smoke/work/x86_64/airootfs
  '

iso="$(find "${project_root}/build/install-smoke/iso" -maxdepth 1 \
  -type f -name 'aios-*.iso' -print -quit)"
if [[ -z "${iso}" || ! -r "${iso}" ]]; then
  echo "the destructive-test build produced no readable ISO" >&2
  exit 1
fi

# The builder needs mount capabilities for mkarchiso. QEMU deliberately runs in
# a separate non-privileged container that receives only KVM, not host disks.
docker run --rm \
  --device /dev/kvm:/dev/kvm \
  -e AIOS_ARCHIVE_DATE="${AIOS_ARCHIVE_DATE}" \
  -e AIOS_E2E_MARKER="${marker}" \
  -e AIOS_E2E_SERIAL="${serial}" \
  -e AIOS_INSTALL_SMOKE_ISO="/work/${iso#"${project_root}/"}" \
  -v "${project_root}:/work" \
  -w /work \
  "${AIOS_BUILDER_IMAGE}" \
  bash -lc '
    printf "Server = https://archive.archlinux.org/repos/%s/\$repo/os/\$arch\n" \
      "${AIOS_ARCHIVE_DATE}" > /etc/pacman.d/mirrorlist
    pacman -Syyuu --noconfirm --needed \
      qemu-system-x86 qemu-system-x86-firmware edk2-ovmf qemu-img socat \
      >/tmp/aios-install-qemu-pacman.log
    scripts/smoke-install-in-container.sh
  '
