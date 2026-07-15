# Building and testing AI OS

The developer image is built in a pinned Arch Linux container, so the host does
not need to be Arch. The tested host path needs Bash, GNU Make, Docker, curl,
roughly 14 GB of free working space, and internet access to the pinned Arch
archive and first-time model download.
QEMU smoke tests additionally need hardware virtualization exposed as
`/dev/kvm`.

The deterministic inputs are recorded in [`config/build.env`](../config/build.env):
the container digest, Arch Archive snapshot, exact `archiso` version, and build
timestamp. Changing one is a deliberate image-input change.

The bundled model repository, immutable revision, filename, byte size, SHA-256,
license, and install location are recorded in
[`config/model.env`](../config/model.env). `make model` fetches it into the
ignored cache and fails closed on a size or checksum mismatch. `make iso` runs
that verification automatically before copying weights into the image.

The first installed-system profile is also designed to work without a network.
[`config/target-packages.x86_64`](../config/target-packages.x86_64) lists its
package roots. The build resolves them from an empty pacman database, embeds the
complete official signed-package closure, generates a local repository, and then
proves a second empty database can resolve using only that repository. The
repository adds roughly 1.1 GB to the image and increases peak build storage;
allow about 20 GB while the installable image is being assembled.

## Commands

Run the fast checks first:

```sh
make check
```

Prepare the generated archiso profile without producing an ISO:

```sh
make profile
```

Build and verify only the embedded offline package repository:

```sh
make offline-repo
```

Prove a clean target can be populated from that repository with container
networking disabled (this extracts a temporary installed root):

```sh
make smoke-offline-repo
```

Build the hybrid BIOS/UEFI image:

```sh
make iso
```

Boot the resulting image under KVM through both firmware paths:

```sh
make smoke
```

`make smoke-bios` and `make smoke-uefi` run the paths independently. A boot is
accepted only after the display manager, `aios` live user, XFCE session, and
AI OS Setup process are all observed. The VM has no network interface. Before the
guest emits its serial marker, it also verifies the private broker socket,
`Super+Shift+A` XFCE binding, and one real response from the bundled model through
the public `ai` client. The harness fails on a partial start or timeout.

## Outputs

- `out/aios-*.iso` and its `.sha256` file are the boot image and checksum.
- `artifacts/build-packages.txt` records packages in the build container.
- `artifacts/live-packages.txt` records packages embedded in the live root.
- `artifacts/smoke-bios.log` and `artifacts/smoke-uefi.log` retain VM serial logs.

These paths are generated and ignored by Git. `make clean` removes all build,
output, and artifact directories; it does not touch source files.

## Current safety boundary

This remains a non-destructive live developer milestone. Offline setup/desktop
chat is now part of the live-image gate, but the Install button is disabled and
web/file/command capabilities are not present. Do not describe it as an
installable release until the blank-disk, encrypted-disk, installed-system boot,
and recovery gates in the product specification pass.
