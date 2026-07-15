#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=config/build.env
source "${project_root}/config/build.env"
manifest="${project_root}/config/target-packages.x86_64"
repo="${AIOS_OFFLINE_REPO_DIR:-${project_root}/build/offline-repo/x86_64}"
resolver="${project_root}/build/offline-resolver"
repo_epoch="${SOURCE_DATE_EPOCH:-${AIOS_SOURCE_DATE_EPOCH}}"

if [[ ! -r "${manifest}" ]]; then
  echo "target package manifest is missing: ${manifest}" >&2
  exit 1
fi
if ! command -v pacman >/dev/null || ! command -v repo-add >/dev/null; then
  echo "pacman and repo-add are required to build the offline repository" >&2
  exit 1
fi

packages=()
while IFS= read -r package; do
  [[ -z "${package}" || "${package}" == \#* ]] && continue
  packages+=("${package}")
done < "${manifest}"
if ((${#packages[@]} == 0)); then
  echo "target package manifest is empty" >&2
  exit 1
fi

rm -rf -- "${resolver}" "${repo}"
mkdir -p -- \
  "${resolver}/root/var/lib/pacman" \
  "${resolver}/cache" \
  "${repo}"
cp -- /etc/pacman.conf "${resolver}/pacman.conf"
# The resolver lives on the bind-mounted workspace. Run its downloader as root
# so pacman's transient alpm user is not denied by host mount ownership.
sed -i 's/^DownloadUser[[:space:]]*=.*/DownloadUser = root/' \
  "${resolver}/pacman.conf"
sed -i "/^\[options\]/a CacheDir = ${resolver}/cache\nCacheDir = /var/cache/pacman/pkg" \
  "${resolver}/pacman.conf"

# Resolve against an empty pacman database so dependencies already installed in
# the builder cannot disappear from the install medium. --dbonly records the
# closure without extracting a second root filesystem.
resolver_args=(
  --config "${resolver}/pacman.conf"
  --root "${resolver}/root"
  --dbpath "${resolver}/root/var/lib/pacman"
  --noconfirm
)
pacman "${resolver_args[@]}" -Sy
pacman "${resolver_args[@]}" -S --dbonly --needed "${packages[@]}"

mapfile -t resolved < <(
  pacman --root "${resolver}/root" \
    --dbpath "${resolver}/root/var/lib/pacman" \
    -Qq | LC_ALL=C sort
)
if ((${#resolved[@]} == 0)); then
  echo "offline dependency resolution produced no packages" >&2
  exit 1
fi

for package in "${resolved[@]}"; do
  version="$(pacman --root "${resolver}/root" \
    --dbpath "${resolver}/root/var/lib/pacman" \
    -Q "${package}" | cut -d ' ' -f2-)"
  archives=()
  for cache in "${resolver}/cache" /var/cache/pacman/pkg; do
    mapfile -t archives < <(find "${cache}" -maxdepth 1 -type f \
      -name "${package}-${version}-*.pkg.tar.zst" -print)
    ((${#archives[@]} > 0)) && break
  done
  if ((${#archives[@]} != 1)); then
    echo "expected exactly one archive for ${package}, found ${#archives[@]}" >&2
    exit 1
  fi
  archive="${archives[0]}"
  signature="${archive}.sig"
  if [[ ! -s "${signature}" ]]; then
    echo "official package signature is missing: ${signature}" >&2
    exit 1
  fi
  cp --reflink=auto -- "${archive}" "${signature}" "${repo}/"
done

(
  cd -- "${repo}"
  mapfile -t archives < <(find . -maxdepth 1 -type f -name '*.pkg.tar.zst' -printf '%f\n' | LC_ALL=C sort)
  repo-add --include-sigs aios-offline.db.tar.zst "${archives[@]}" >/dev/null

  # repo-add preserves transient work-directory mtimes. Repack its two indexes
  # with the pinned image epoch so identical package inputs yield identical ISOs.
  for database in aios-offline.db.tar.zst aios-offline.files.tar.zst; do
    unpack="${resolver}/normalize-${database}"
    mkdir -p -- "${unpack}"
    bsdtar -xf "${database}" -C "${unpack}"
    mapfile -t entries < <(find "${unpack}" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
    tar --zstd --sort=name --mtime="@${repo_epoch}" \
      --owner=0 --group=0 --numeric-owner \
      -C "${unpack}" -cf "${database}.normalized" -- "${entries[@]}"
    mv -- "${database}.normalized" "${database}"
  done
  sha256sum -- \
    *.pkg.tar.zst \
    *.pkg.tar.zst.sig \
    aios-offline.db.tar.zst \
    aios-offline.files.tar.zst > SHA256SUMS
  printf '%s\n' "${resolved[@]}" > packages.txt
  find . -mindepth 1 -maxdepth 1 \
    -exec touch -h --date="@${repo_epoch}" -- {} +
)

# Prove the generated file repository can satisfy the same roots with no mirror
# fallback. This is a second empty database, backed only by the finished repo.
verify_root="${resolver}/verify-root"
mkdir -p -- "${verify_root}/var/lib/pacman"
cp -- "${project_root}/config/offline-pacman.conf" \
  "${resolver}/verify-pacman.conf"
sed -i \
  -e "s|file:///usr/share/aios/repo/x86_64|file://${repo}|" \
  -e "/^\[options\]/a CacheDir = ${repo}\nDownloadUser = root" \
  "${resolver}/verify-pacman.conf"
verify_args=(
  --config "${resolver}/verify-pacman.conf"
  --root "${verify_root}"
  --dbpath "${verify_root}/var/lib/pacman"
  --noconfirm
)
pacman "${verify_args[@]}" -Sy >/dev/null
pacman "${verify_args[@]}" -S --dbonly --needed "${packages[@]}" >/dev/null
mapfile -t verified < <(
  pacman --config "${resolver}/verify-pacman.conf" \
    --root "${verify_root}" \
    --dbpath "${verify_root}/var/lib/pacman" \
    -Qq | LC_ALL=C sort
)
if [[ "$(printf '%s\n' "${resolved[@]}" | sha256sum | cut -d ' ' -f1)" != \
      "$(printf '%s\n' "${verified[@]}" | sha256sum | cut -d ' ' -f1)" ]]; then
  echo "offline repository verification produced a different dependency closure" >&2
  exit 1
fi

rm -rf -- "${resolver}"
printf 'Built offline repository: %s packages, %s bytes\n' \
  "${#resolved[@]}" \
  "$(du --bytes --summarize "${repo}" | cut -f1)"
