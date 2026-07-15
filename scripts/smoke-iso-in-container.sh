#!/usr/bin/env bash
set -euo pipefail

mode="${AIOS_SMOKE_MODE:?missing mode}"
iso="${AIOS_ISO:?missing ISO path}"
log="/work/artifacts/smoke-${mode}.log"
monitor="/work/build/smoke/qemu-${mode}.monitor"
screenshot="/work/artifacts/smoke-${mode}.ppm"
mkdir -p /work/artifacts /work/build/smoke
rm -f "${log}" "${monitor}" "${screenshot}"

common=(
  -machine "q35,accel=kvm"
  -cpu host
  -m 2048
  -smp 2
  -nic none
  -boot order=d
  -cdrom "${iso}"
  -display none
  -serial stdio
  -monitor "unix:${monitor},server=on,wait=off"
  -no-reboot
)

firmware=()
if [[ "${mode}" == "uefi" ]]; then
  code=/usr/share/edk2/x64/OVMF_CODE.4m.fd
  vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
  if [[ ! -r "${code}" || ! -r "${vars}" ]]; then
    echo "the pinned generic OVMF 4 MiB firmware pair was not found" >&2
    exit 1
  fi
  cp "${vars}" /work/build/smoke/OVMF_VARS.fd
  firmware=(
    -drive "if=pflash,format=raw,readonly=on,file=${code}"
    -drive "if=pflash,format=raw,file=/work/build/smoke/OVMF_VARS.fd"
  )
fi

qemu-system-x86_64 "${common[@]}" "${firmware[@]}" >"${log}" 2>&1 &
qemu_pid=$!
# Invoked indirectly by the EXIT trap.
# shellcheck disable=SC2329
cleanup() {
  kill "${qemu_pid}" 2>/dev/null || true
  wait "${qemu_pid}" 2>/dev/null || true
}
trap cleanup EXIT

capture_screen() {
  for _attempt in $(seq 1 20); do
    [[ -S "${monitor}" ]] && break
    sleep 0.1
  done
  if [[ ! -S "${monitor}" ]]; then
    echo "QEMU monitor socket was not created" >&2
    return 1
  fi

  printf 'screendump %s\n' "${screenshot}" \
    | timeout 3 socat -T 1 - "UNIX-CONNECT:${monitor}" >/dev/null 2>&1 || true
  for _attempt in $(seq 1 20); do
    [[ -s "${screenshot}" ]] && break
    sleep 0.1
  done
  if [[ ! -s "${screenshot}" || "$(head -c 2 "${screenshot}")" != P6 ]]; then
    echo "QEMU did not produce a valid PPM framebuffer capture" >&2
    return 1
  fi
  if ! tail -n +4 "${screenshot}" | od -An -v -tu1 | awk '
    { for (field = 1; field <= NF; field++) if ($field > 200) bright++ }
    END { exit !(bright >= 1000000) }
  '; then
    echo "QEMU framebuffer lacks a setup-sized bright surface" >&2
    return 1
  fi
}

for _attempt in $(seq 1 240); do
  if grep -q 'AIOS_LIVE_READY' "${log}"; then
    sleep 15
    capture_screen
    echo "AI OS ${mode} live boot smoke passed"
    exit 0
  fi
  if grep -q 'AIOS_LIVE_FAILED' "${log}"; then
    echo "AI OS reached the live desktop but the session/setup readiness check failed" >&2
    tail -n 120 "${log}" >&2
    exit 1
  fi
  if ! kill -0 "${qemu_pid}" 2>/dev/null; then
    echo "QEMU exited before the AI OS ready marker" >&2
    tail -n 120 "${log}" >&2
    exit 1
  fi
  sleep 1
done

echo "timed out waiting for AI OS ${mode} ready marker" >&2
tail -n 120 "${log}" >&2
exit 1
