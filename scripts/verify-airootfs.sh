#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/build.env
source "${project_root}/config/build.env"
# shellcheck source=config/model.env
source "${project_root}/config/model.env"
root="${1:?usage: verify-airootfs.sh path-to-airootfs}"
if [[ ! -d "${root}" ]]; then
  echo "airootfs is missing: ${root}" >&2
  exit 1
fi

require_mode() {
  local expected="$1"
  local path="$2"
  local actual
  actual="$(stat --format='%a' "${root}${path}")"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "wrong mode for ${path}: expected ${expected}, got ${actual}" >&2
    exit 1
  fi
}

require_mode 755 /usr/bin/aios-setup
require_mode 755 /usr/lib/aios/install_engine.py
require_mode 644 /usr/lib/aios/install_plan.py
require_mode 755 /usr/bin/ai
require_mode 755 /usr/bin/aios-chat
require_mode 755 /usr/local/lib/aios/configure-assistant-shortcut
require_mode 755 /usr/local/lib/aios/create-live-user
require_mode 755 /usr/local/lib/aios/live-ready
require_mode 440 /etc/sudoers.d/10-aios-live
require_mode 644 "${AIOS_MODEL_INSTALL_DIR}/${AIOS_MODEL_FILENAME}"
require_mode 644 /usr/share/aios/offline-pacman.conf

test "$(readlink "${root}/etc/systemd/system/default.target")" = /usr/lib/systemd/system/graphical.target
test "$(readlink "${root}/etc/systemd/system/display-manager.service")" = /usr/lib/systemd/system/lightdm.service
test "$(readlink "${root}/etc/systemd/user/default.target.wants/aios-assistantd.service")" = \
  /usr/lib/systemd/user/aios-assistantd.service

assistant_unit="${root}/usr/lib/systemd/user/aios-assistantd.service"
grep -qxF 'RuntimeDirectory=aios' "${assistant_unit}"
grep -qxF 'RuntimeDirectoryMode=0700' "${assistant_unit}"
grep -qxF 'ProtectHome=tmpfs' "${assistant_unit}"
grep -qxF 'PrivateNetwork=yes' "${assistant_unit}"
if grep -qxF 'ProtectHome=yes' "${assistant_unit}"; then
  echo 'ProtectHome=yes masks the assistant runtime directory' >&2
  exit 1
fi

model="${root}${AIOS_MODEL_INSTALL_DIR}/${AIOS_MODEL_FILENAME}"
test "$(stat --format='%s' "${model}")" = "${AIOS_MODEL_SIZE}"
printf '%s  %s\n' "${AIOS_MODEL_SHA256}" "${model}" | sha256sum --check --status

offline_repo="${root}/usr/share/aios/repo/x86_64"
test -L "${offline_repo}/aios-offline.db"
test "$(readlink "${offline_repo}/aios-offline.db")" = aios-offline.db.tar.zst
grep -qxF 'Server = file:///usr/share/aios/repo/x86_64' \
  "${root}/usr/share/aios/offline-pacman.conf"
if grep -Eq 'https?://' "${root}/usr/share/aios/offline-pacman.conf"; then
  echo 'offline pacman configuration must not contain a network mirror' >&2
  exit 1
fi
(
  cd -- "${offline_repo}"
  sha256sum --check --strict SHA256SUMS >/dev/null
  test "$(find . -maxdepth 1 -type f -name '*.pkg.tar.zst' | wc -l)" = \
    "$(wc -l < packages.txt)"
  test "$(find . -maxdepth 1 -type f -name '*.pkg.tar.zst.sig' | wc -l)" = \
    "$(wc -l < packages.txt)"
)

arch-chroot "${root}" /usr/bin/aios-setup --self-test >/dev/null
arch-chroot "${root}" /usr/bin/python /usr/lib/aios/install_engine.py --help >/dev/null
arch-chroot "${root}" /usr/bin/python \
  /usr/lib/aios/assistant/assistantd.py --self-test >/dev/null
arch-chroot "${root}" /usr/bin/ai --help >/dev/null
arch-chroot "${root}" /usr/bin/systemd-analyze verify \
  /usr/lib/systemd/user/aios-assistantd.service >/dev/null
arch-chroot "${root}" /usr/bin/visudo -c -f /etc/sudoers >/dev/null
test "$(arch-chroot "${root}" /usr/bin/pacman -Q archinstall)" = \
  "archinstall ${AIOS_ARCHINSTALL_VERSION}"
test "$(arch-chroot "${root}" /usr/bin/pacman -Q arch-install-scripts)" = \
  "arch-install-scripts ${AIOS_ARCH_INSTALL_SCRIPTS_VERSION}"
test "$(arch-chroot "${root}" /usr/bin/pacman -Q llama-cpp)" = \
  "llama-cpp ${AIOS_LLAMA_CPP_VERSION}"
arch-chroot "${root}" /usr/bin/getent group autologin >/dev/null
grep -qxF 'g autologin -' "${root}/usr/lib/sysusers.d/aios-live.conf"
grep -q 'wheel audio video storage autologin' \
  "${root}/usr/local/lib/aios/create-live-user"

if [[ "${AIOS_VERIFY_INSTALL_E2E:-0}" == 1 ]]; then
  require_mode 755 /usr/local/lib/aios/install-e2e
  require_mode 755 /usr/local/lib/aios/installed-ready
  require_mode 755 /usr/share/aios/e2e/installed-ready
  require_mode 644 /etc/systemd/system/aios-install-e2e.service
  require_mode 644 /etc/systemd/system/aios-installed-ready.service
  require_mode 644 /usr/share/aios/e2e/aios-installed-ready.service
  require_mode 644 /usr/share/aios/e2e/lightdm-autologin.conf
  require_mode 644 /usr/share/aios/e2e/chat-autostart.desktop
  require_mode 400 /usr/share/aios/e2e/arming
  test "$(sed -n '1p' "${root}/usr/share/aios/e2e/arming")" = \
    "${AIOS_E2E_MARKER:?missing test marker}"
  test "$(sed -n '2p' "${root}/usr/share/aios/e2e/arming")" = \
    "${AIOS_E2E_SERIAL:?missing test serial}"
  test "$(wc -l < "${root}/usr/share/aios/e2e/arming")" = 2
  test "$(readlink "${root}/etc/systemd/system/multi-user.target.wants/aios-install-e2e.service")" = \
    /etc/systemd/system/aios-install-e2e.service
  arch-chroot "${root}" /usr/bin/systemd-analyze verify \
    /etc/systemd/system/aios-install-e2e.service \
    /etc/systemd/system/aios-installed-ready.service >/dev/null
else
  test ! -e "${root}/usr/local/lib/aios/install-e2e"
  test ! -e "${root}/usr/local/lib/aios/installed-ready"
  test ! -e "${root}/etc/systemd/system/aios-install-e2e.service"
  test ! -e "${root}/etc/systemd/system/aios-installed-ready.service"
  test ! -e "${root}/usr/share/aios/e2e"
fi

echo "Verified AI OS live root"
