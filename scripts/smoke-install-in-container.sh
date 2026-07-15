#!/usr/bin/env bash
set -euo pipefail

iso="${AIOS_INSTALL_SMOKE_ISO:?missing destructive-test ISO path}"
marker="${AIOS_E2E_MARKER:?missing per-run test marker}"
serial="${AIOS_E2E_SERIAL:?missing per-run test disk serial}"
if [[ ! "${marker}" =~ ^AIOS_E2E_[0-9a-f]{32}$ \
  || ! "${serial}" =~ ^AE[0-9a-f]{16}$ \
  || "${marker:9:16}" != "${serial#AE}" ]]; then
  echo "per-run destructive-test arming material is malformed" >&2
  exit 1
fi
work=/work/build/install-smoke
artifacts=/work/artifacts
disk="${work}/target.qcow2"
vars_copy="${work}/OVMF_VARS.fd"
install_log="${artifacts}/smoke-install-uefi.log"
installed_log="${artifacts}/smoke-installed-uefi.log"
monitor="${work}/installed.monitor"
screenshot="${artifacts}/smoke-installed-uefi.ppm"

code=/usr/share/edk2/x64/OVMF_CODE.4m.fd
vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
if [[ ! -r "${code}" || ! -r "${vars}" ]]; then
  echo "the pinned generic OVMF 4 MiB firmware pair was not found" >&2
  exit 1
fi

rm -f "${disk}" "${vars_copy}" "${install_log}" "${installed_log}" \
  "${monitor}" "${screenshot}"
cp "${vars}" "${vars_copy}"
qemu-img create -f qcow2 "${disk}" 32G >/dev/null

disk_args=(
  -device "virtio-scsi-pci,id=scsi"
  -drive "if=none,id=target,format=qcow2,file=${disk},cache=unsafe"
  -device "scsi-hd,bus=scsi.0,drive=target,serial=${serial},vendor=AIOS,product=INSTALL_DISK"
)
firmware_args=(
  -drive "if=pflash,format=raw,readonly=on,file=${code}"
  -drive "if=pflash,format=raw,file=${vars_copy}"
)
common_args=(
  -machine "q35,accel=kvm"
  -cpu host
  -m 4096
  -smp 4
  -nic none
  -display none
  -no-reboot
)

qemu-system-x86_64 \
  "${common_args[@]}" \
  "${firmware_args[@]}" \
  "${disk_args[@]}" \
  -boot order=d \
  -cdrom "${iso}" \
  -fw_cfg "name=opt/aios/e2e,string=${marker}" \
  -serial stdio >"${install_log}" 2>&1 &
install_pid=$!

cleanup_install() {
  kill "${install_pid}" 2>/dev/null || true
  wait "${install_pid}" 2>/dev/null || true
}
trap cleanup_install EXIT

install_complete=0
for _attempt in $(seq 1 2400); do
  if grep -q '^AIOS_INSTALL_COMPLETE$' "${install_log}"; then
    install_complete=1
    break
  fi
  if grep -q '^AIOS_INSTALL_FAILED' "${install_log}"; then
    echo "AI OS installation smoke failed inside the live guest" >&2
    tail -n 160 "${install_log}" >&2
    exit 1
  fi
  if ! kill -0 "${install_pid}" 2>/dev/null; then
    echo "installation guest exited before its completion marker" >&2
    tail -n 160 "${install_log}" >&2
    exit 1
  fi
  sleep 1
done
if (( ! install_complete )); then
  echo "timed out waiting for the destructive installation" >&2
  tail -n 160 "${install_log}" >&2
  exit 1
fi

for _attempt in $(seq 1 90); do
  if ! kill -0 "${install_pid}" 2>/dev/null; then
    break
  fi
  sleep 1
done
if kill -0 "${install_pid}" 2>/dev/null; then
  echo "installation guest did not power off cleanly" >&2
  exit 1
fi
wait "${install_pid}" || true
trap - EXIT

qemu-system-x86_64 \
  "${common_args[@]}" \
  "${firmware_args[@]}" \
  "${disk_args[@]}" \
  -boot order=c \
  -serial stdio \
  -monitor "unix:${monitor},server=on,wait=off" \
  >"${installed_log}" 2>&1 &
installed_pid=$!

cleanup_installed() {
  kill "${installed_pid}" 2>/dev/null || true
  wait "${installed_pid}" 2>/dev/null || true
}
trap cleanup_installed EXIT

capture_screen() {
  for _attempt in $(seq 1 40); do
    [[ -S "${monitor}" ]] && break
    sleep 0.1
  done
  if [[ ! -S "${monitor}" ]]; then
    echo "installed-system QEMU monitor was not created" >&2
    return 1
  fi
  printf 'screendump %s\n' "${screenshot}" \
    | timeout 3 socat -T 1 - "UNIX-CONNECT:${monitor}" >/dev/null 2>&1 || true
  for _attempt in $(seq 1 30); do
    [[ -s "${screenshot}" ]] && break
    sleep 0.1
  done
  if [[ ! -s "${screenshot}" || "$(head -c 2 "${screenshot}")" != P6 ]]; then
    return 1
  fi
  tail -n +4 "${screenshot}" | od -An -v -tu1 | awk '
    { for (field = 1; field <= NF; field++) if ($field > 200) bright++ }
    END { exit !(bright >= 500000) }
  '
}

for _attempt in $(seq 1 600); do
  if grep -q '^AIOS_INSTALLED_READY$' "${installed_log}"; then
    sleep 5
    capture_screen
    echo "AI OS destructive UEFI install and installed-system smoke passed"
    exit 0
  fi
  if grep -q '^AIOS_INSTALLED_FAILED' "${installed_log}"; then
    echo "the installed AI OS desktop readiness check failed" >&2
    tail -n 160 "${installed_log}" >&2
    exit 1
  fi
  if ! kill -0 "${installed_pid}" 2>/dev/null; then
    echo "installed-system guest exited before its readiness marker" >&2
    tail -n 160 "${installed_log}" >&2
    exit 1
  fi
  sleep 1
done

echo "timed out waiting for the installed AI OS desktop" >&2
tail -n 160 "${installed_log}" >&2
exit 1
