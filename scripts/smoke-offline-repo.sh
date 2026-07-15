#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/build.env
source "${project_root}/config/build.env"
repo="${project_root}/build/offline-repo/x86_64"

for path in \
  "${repo}/aios-offline.db" \
  "${repo}/SHA256SUMS" \
  "${repo}/packages.txt"; do
  if [[ ! -e "${path}" ]]; then
    echo "offline repository is missing; run make offline-repo first: ${path}" >&2
    exit 1
  fi
done

rm -rf -- "${project_root}/build/offline-pacstrap"

docker run --rm --privileged --network none \
  -e AIOS_ARCH_INSTALL_SCRIPTS_VERSION="${AIOS_ARCH_INSTALL_SCRIPTS_VERSION}" \
  -e AIOS_LLAMA_CPP_VERSION="${AIOS_LLAMA_CPP_VERSION}" \
  -v "${project_root}:/work" \
  -v "${project_root}/cache/pacman:/bootstrap-cache:ro" \
  -v "${repo}:/usr/share/aios/repo/x86_64:ro" \
  -w /work \
  "${AIOS_BUILDER_IMAGE}" \
  bash -lc '
    set -euo pipefail
    package="/bootstrap-cache/arch-install-scripts-${AIOS_ARCH_INSTALL_SCRIPTS_VERSION}-any.pkg.tar.zst"
    test -s "${package}"
    test -s "${package}.sig"
    pacman-key --verify "${package}.sig" "${package}" >/dev/null
    pacman -U --noconfirm "${package}" >/dev/null
    test "$(pacman -Q arch-install-scripts)" = \
      "arch-install-scripts ${AIOS_ARCH_INSTALL_SCRIPTS_VERSION}"

    mapfile -t packages < <(
      sed -e "/^[[:space:]]*#/d" -e "/^[[:space:]]*$/d" \
        /work/config/target-packages.x86_64
    )
    mkdir -p /work/build/offline-pacstrap
    pacstrap -C /work/config/offline-pacman.conf -K -M \
      /work/build/offline-pacstrap "${packages[@]}" >/tmp/pacstrap.log

    pacman --config /work/config/offline-pacman.conf \
      --root /work/build/offline-pacstrap -Qq | LC_ALL=C sort \
      > /tmp/installed-packages.txt
    cmp /work/build/offline-repo/x86_64/packages.txt \
      /tmp/installed-packages.txt
    test "$(pacman --config /work/config/offline-pacman.conf \
      --root /work/build/offline-pacstrap -Q llama-cpp)" = \
      "llama-cpp ${AIOS_LLAMA_CPP_VERSION}"
    test -x /work/build/offline-pacstrap/usr/bin/llama-simple
    test -x /work/build/offline-pacstrap/usr/bin/startxfce4
    test -x /work/build/offline-pacstrap/usr/bin/lightdm
    rm -rf -- /work/build/offline-pacstrap
  '

echo 'Offline repository pacstrap smoke passed with Docker networking disabled'
