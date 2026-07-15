#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/build.env
source "${project_root}/config/build.env"
image="${AIOS_BUILDER_IMAGE}"

mkdir -p "${project_root}/build" "${project_root}/out" "${project_root}/artifacts" "${project_root}/cache/pacman"
"${project_root}/scripts/fetch-model.sh"
rm -f "${project_root}"/out/aios-*.iso "${project_root}"/out/aios-*.iso.sha256
find "${project_root}/cache/pacman" -mindepth 1 -maxdepth 1 -type d -name 'download-*' -exec rm -rf -- {} +
chmod 0777 "${project_root}/cache/pacman"

docker run --rm --privileged \
  -e AIOS_ARCHIVE_DATE="${AIOS_ARCHIVE_DATE}" \
  -e AIOS_ARCHISO_VERSION="${AIOS_ARCHISO_VERSION}" \
  -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-${AIOS_SOURCE_DATE_EPOCH}}" \
  -v "${project_root}:/work" \
  -v "${project_root}/cache/pacman:/var/cache/pacman/pkg" \
  -w /work \
  "${image}" \
  bash -lc 'printf "Server = https://archive.archlinux.org/repos/%s/\$repo/os/\$arch\n" "${AIOS_ARCHIVE_DATE}" > /etc/pacman.d/mirrorlist && pacman -Syyuu --noconfirm --needed archiso >/tmp/aios-pacman.log && test "$(pacman -Q archiso)" = "archiso ${AIOS_ARCHISO_VERSION}" && scripts/prepare-profile.sh && rm -rf build/work && mkarchiso -v -w build/work -o out build/profile && scripts/verify-airootfs.sh build/work/x86_64/airootfs && pacman -Q > artifacts/build-packages.txt && arch-chroot build/work/x86_64/airootfs pacman -Q > artifacts/live-packages.txt && rm -rf build/work'

iso="$(find "${project_root}/out" -maxdepth 1 -type f -name 'aios-*.iso' -print -quit)"
if [[ -z "${iso}" ]]; then
  echo "mkarchiso completed without producing an AI OS ISO" >&2
  exit 1
fi

sha256sum "${iso}" > "${iso}.sha256"
stat --printf='ISO: %n\nSize: %s bytes\n' "${iso}"
cat "${iso}.sha256"
