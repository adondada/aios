#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/model.env
source "${project_root}/config/model.env"
profile="${AIOS_PROFILE_DIR:-${project_root}/build/profile}"
releng="/usr/share/archiso/configs/releng"
model_cache="${project_root}/cache/models/${AIOS_MODEL_FILENAME}"
install_e2e="${AIOS_INSTALL_E2E:-0}"
e2e_marker="${AIOS_E2E_MARKER:-}"
e2e_serial="${AIOS_E2E_SERIAL:-}"

if [[ "${install_e2e}" != 0 && "${install_e2e}" != 1 ]]; then
  echo "AIOS_INSTALL_E2E must be 0 or 1" >&2
  exit 1
fi
if [[ "${install_e2e}" == 1 ]]; then
  if [[ ! "${e2e_marker}" =~ ^AIOS_E2E_[0-9a-f]{32}$ \
    || ! "${e2e_serial}" =~ ^AE[0-9a-f]{16}$ \
    || "${e2e_marker:9:16}" != "${e2e_serial#AE}" ]]; then
    echo "test-only arming material is missing or malformed" >&2
    exit 1
  fi
fi

if [[ ! -r "${releng}/profiledef.sh" ]]; then
  echo "archiso releng profile is missing; install archiso first" >&2
  exit 1
fi

required=(
  "${project_root}/archiso/live-packages.x86_64"
  "${project_root}/config/installer-options.json"
  "${project_root}/config/model.env"
  "${project_root}/config/offline-pacman.conf"
  "${project_root}/config/target-packages.x86_64"
  "${model_cache}"
  "${project_root}/src/assistant/__init__.py"
  "${project_root}/src/assistant/ai.py"
  "${project_root}/src/assistant/aios_chat.py"
  "${project_root}/src/assistant/assistantd.py"
  "${project_root}/src/assistant/client.py"
  "${project_root}/src/assistant/presentation.py"
  "${project_root}/src/assistant/protocol.py"
  "${project_root}/src/installer/aios_setup.py"
  "${project_root}/src/installer/install_engine.py"
  "${project_root}/src/installer/install_plan.py"
  "${project_root}/src/installer/state.py"
)
if [[ "${install_e2e}" == 1 ]]; then
  required+=(
    "${project_root}/tests/e2e/aios-install-e2e.service"
    "${project_root}/tests/e2e/aios-installed-ready.service"
    "${project_root}/tests/e2e/chat-autostart.desktop"
    "${project_root}/tests/e2e/install-from-live.py"
    "${project_root}/tests/e2e/installed-ready"
    "${project_root}/tests/e2e/lightdm-autologin.conf"
  )
fi
for path in "${required[@]}"; do
  if [[ ! -r "${path}" ]]; then
    echo "required input is missing: ${path}" >&2
    exit 1
  fi
done

"${project_root}/scripts/build-offline-repo.sh"
offline_repo="${project_root}/build/offline-repo/x86_64"
for path in aios-offline.db SHA256SUMS packages.txt; do
  if [[ ! -e "${offline_repo}/${path}" ]]; then
    echo "offline repository input is missing: ${offline_repo}/${path}" >&2
    exit 1
  fi
done

rm -rf -- "${profile}"
mkdir -p -- "${profile}"
cp -a -- "${releng}/." "${profile}/"

while IFS= read -r package; do
  [[ -z "${package}" || "${package}" == \#* ]] && continue
  if ! grep -qxF -- "${package}" "${profile}/packages.x86_64"; then
    printf '%s\n' "${package}" >> "${profile}/packages.x86_64"
  fi
done < "${project_root}/archiso/live-packages.x86_64"
LC_ALL=C sort -u -o "${profile}/packages.x86_64" "${profile}/packages.x86_64"

cp -a -- "${project_root}/archiso/overlay/." "${profile}/airootfs/"
install -Dm755 "${project_root}/src/installer/aios_setup.py" "${profile}/airootfs/usr/lib/aios/aios_setup.py"
install -Dm755 "${project_root}/src/installer/install_engine.py" "${profile}/airootfs/usr/lib/aios/install_engine.py"
install -Dm644 "${project_root}/src/installer/install_plan.py" "${profile}/airootfs/usr/lib/aios/install_plan.py"
install -Dm644 "${project_root}/src/installer/state.py" "${profile}/airootfs/usr/lib/aios/state.py"
install -Dm644 "${project_root}/config/installer-options.json" "${profile}/airootfs/usr/share/aios/installer-options.json"
install -d -m 0755 "${profile}/airootfs/usr/lib/aios/assistant"
install -m 0644 \
  "${project_root}/src/assistant/__init__.py" \
  "${project_root}/src/assistant/client.py" \
  "${project_root}/src/assistant/presentation.py" \
  "${project_root}/src/assistant/protocol.py" \
  "${profile}/airootfs/usr/lib/aios/assistant/"
install -m 0755 \
  "${project_root}/src/assistant/ai.py" \
  "${project_root}/src/assistant/aios_chat.py" \
  "${project_root}/src/assistant/assistantd.py" \
  "${profile}/airootfs/usr/lib/aios/assistant/"
install -Dm644 "${model_cache}" \
  "${profile}/airootfs${AIOS_MODEL_INSTALL_DIR}/${AIOS_MODEL_FILENAME}"
install -Dm644 "${project_root}/config/model.env" \
  "${profile}/airootfs/usr/share/aios/model.env"
install -Dm644 "${project_root}/config/offline-pacman.conf" \
  "${profile}/airootfs/usr/share/aios/offline-pacman.conf"
install -d -m 0755 \
  "${profile}/airootfs/usr/share/aios/repo/x86_64"
cp -a -- "${offline_repo}/." \
  "${profile}/airootfs/usr/share/aios/repo/x86_64/"
install -Dm644 /usr/share/licenses/spdx/Apache-2.0.txt \
  "${profile}/airootfs/usr/share/licenses/aios-model-qwen2.5-0.5b/LICENSE"
install -Dm644 "${project_root}/docs/security-model.md" \
  "${profile}/airootfs/usr/share/doc/aios/security-model.md"
install -Dm440 "${project_root}/archiso/overlay/etc/sudoers.d/10-aios-live" "${profile}/airootfs/etc/sudoers.d/10-aios-live"

if [[ "${install_e2e}" == 1 ]]; then
  install -Dm755 "${project_root}/tests/e2e/install-from-live.py" \
    "${profile}/airootfs/usr/local/lib/aios/install-e2e"
  install -Dm644 "${project_root}/tests/e2e/aios-install-e2e.service" \
    "${profile}/airootfs/etc/systemd/system/aios-install-e2e.service"
  install -Dm755 "${project_root}/tests/e2e/installed-ready" \
    "${profile}/airootfs/usr/share/aios/e2e/installed-ready"
  install -Dm755 "${project_root}/tests/e2e/installed-ready" \
    "${profile}/airootfs/usr/local/lib/aios/installed-ready"
  install -Dm644 "${project_root}/tests/e2e/aios-installed-ready.service" \
    "${profile}/airootfs/usr/share/aios/e2e/aios-installed-ready.service"
  install -Dm644 "${project_root}/tests/e2e/aios-installed-ready.service" \
    "${profile}/airootfs/etc/systemd/system/aios-installed-ready.service"
  install -Dm644 "${project_root}/tests/e2e/lightdm-autologin.conf" \
    "${profile}/airootfs/usr/share/aios/e2e/lightdm-autologin.conf"
  install -Dm644 "${project_root}/tests/e2e/chat-autostart.desktop" \
    "${profile}/airootfs/usr/share/aios/e2e/chat-autostart.desktop"
  printf '%s\n%s\n' "${e2e_marker}" "${e2e_serial}" \
    > "${profile}/airootfs/usr/share/aios/e2e/arming"
  chmod 0400 "${profile}/airootfs/usr/share/aios/e2e/arming"
fi

# The replacement deliberately writes a command substitution into profiledef.sh.
# shellcheck disable=SC2016
sed -i \
  -e 's/^iso_name=.*/iso_name="aios"/' \
  -e 's/^iso_label=.*/iso_label="AIOS_$(date --date="@${SOURCE_DATE_EPOCH:-$(date +%s)}" +%Y%m)"/' \
  -e 's|^iso_publisher=.*|iso_publisher="AI OS Project"|' \
  -e 's|^iso_application=.*|iso_application="AI OS Live/Install Media"|' \
  -e "s|^airootfs_image_tool_options=.*|airootfs_image_tool_options=('-comp' 'zstd' '-Xcompression-level' '15' '-b' '1M')|" \
  "${profile}/profiledef.sh"

sed -i '/^file_permissions=(/a\
  ["/etc/sudoers.d/10-aios-live"]="0:0:440"\
  ["/usr/bin/ai"]="0:0:755"\
  ["/usr/bin/aios-chat"]="0:0:755"\
  ["/usr/bin/aios-setup"]="0:0:755"\
  ["/usr/lib/aios/install_engine.py"]="0:0:755"\
  ["/usr/local/lib/aios/configure-assistant-shortcut"]="0:0:755"\
  ["/usr/local/lib/aios/create-live-user"]="0:0:755"\
  ["/usr/local/lib/aios/live-ready"]="0:0:755"' \
  "${profile}/profiledef.sh"

if [[ "${install_e2e}" == 1 ]]; then
  sed -i '/^file_permissions=(/a\
  ["/usr/local/lib/aios/install-e2e"]="0:0:755"\
  ["/usr/local/lib/aios/installed-ready"]="0:0:755"\
  ["/usr/share/aios/e2e/installed-ready"]="0:0:755"\
  ["/usr/share/aios/e2e/arming"]="0:0:400"' \
    "${profile}/profiledef.sh"
fi

sed -i 's/Arch Linux/AI OS/g' "${profile}/grub/grub.cfg" "${profile}/grub/loopback.cfg"
find "${profile}/syslinux" -type f -name '*.cfg' -exec sed -i 's/Arch Linux/AI OS/g' {} +

mkdir -p \
  "${profile}/airootfs/etc/systemd/user/default.target.wants" \
  "${profile}/airootfs/etc/systemd/system/graphical.target.wants" \
  "${profile}/airootfs/etc/systemd/system/multi-user.target.wants"

rm -f \
  "${profile}/airootfs/etc/systemd/system/multi-user.target.wants/iwd.service" \
  "${profile}/airootfs/etc/systemd/system/multi-user.target.wants/systemd-networkd.service" \
  "${profile}/airootfs/etc/systemd/system/sockets.target.wants/systemd-networkd.socket" \
  "${profile}/airootfs/etc/systemd/system/network-online.target.wants/systemd-networkd-wait-online.service"

ln -sfn /usr/lib/systemd/system/graphical.target "${profile}/airootfs/etc/systemd/system/default.target"
ln -sfn /usr/lib/systemd/system/lightdm.service "${profile}/airootfs/etc/systemd/system/display-manager.service"
ln -sfn /usr/lib/systemd/system/NetworkManager.service "${profile}/airootfs/etc/systemd/system/multi-user.target.wants/NetworkManager.service"
ln -sfn /usr/lib/systemd/user/aios-assistantd.service \
  "${profile}/airootfs/etc/systemd/user/default.target.wants/aios-assistantd.service"
ln -sfn /etc/systemd/system/aios-live-user.service "${profile}/airootfs/etc/systemd/system/graphical.target.wants/aios-live-user.service"
ln -sfn /etc/systemd/system/aios-ready.service "${profile}/airootfs/etc/systemd/system/graphical.target.wants/aios-ready.service"

if [[ "${install_e2e}" == 1 ]]; then
  ln -sfn /etc/systemd/system/aios-install-e2e.service \
    "${profile}/airootfs/etc/systemd/system/multi-user.target.wants/aios-install-e2e.service"
fi

PYTHONPATH="${profile}/airootfs/usr/lib/aios" \
AIOS_INSTALLER_OPTIONS="${profile}/airootfs/usr/share/aios/installer-options.json" \
python "${profile}/airootfs/usr/lib/aios/aios_setup.py" --self-test >/dev/null

echo "Prepared AI OS archiso profile at ${profile}"
