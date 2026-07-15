# AI OS product specification

Status: draft 0.2 — 2026-07-15

## Verified developer milestone

On 2026-07-15, the model-bearing live image passed 28 unit tests, installer and
broker self-tests, in-root launcher/unit/model/sudo validation, GTK rendering
under Xvfb, and KVM boots through both BIOS and UEFI. Each VM reached an
authenticated XFCE live session, kept AI OS Setup running, verified the
`Super+Shift+A` binding, and received a real answer from the bundled model through
the public `ai` client. Both guests used `-nic none`, so this result did not depend
on a network service. The tested ISO is 2,844,164,096 bytes with SHA-256
`c47955c919f43f6d357969b83bbd818221d19acdb26c7be215d87a3562546f70`.

This evidence covers the non-destructive live and offline-chat path only. Disk
mutation remains disabled; no web broker, file/action runner, installed-system
boot, or alternate shell is claimed to work yet.

## Product promise

AI OS is a usable Arch-based desktop operating system whose local assistant is a
first-class OS surface, not a browser bookmark. The assistant is visible during
installation and available from any installed desktop session. Local inference,
clear consent, reversible edits, and an ordinary non-AI path through the system
are core requirements.

## Required user journey

1. The ISO boots on x86-64 BIOS and UEFI machines and presents a live desktop.
2. AI OS Setup starts automatically and remains usable without the assistant.
3. Setup covers language, network, storage, encryption, user, locale, shell, AI
   model, AI permissions, review, install, and recovery information.
4. A compact assistant panel is reachable on every setup page. The bundled
   offline model must answer setup questions without a network connection.
5. The user chooses exactly one primary desktop environment or standalone window
   manager for v1. Additional shells can be installed later.
6. Setup installs a bootable system and records no plaintext credentials in logs
   or persistent installer configuration.
7. After reboot, the selected display/session stack starts and the non-root user
   can log in.
8. One documented global shortcut opens the same assistant UI in every supported
   shell. A launcher entry and terminal command are fallback entry points.
9. Chat works with network disabled. Web search is visibly marked and only occurs
   when enabled by the user or approved for that request.
10. File edits show the target paths and diff before application. Commands show
    the exact command, working directory, privilege level, network access, and
    expected risk before execution.
11. AI actions run as the signed-in user by default. Privileged actions require a
    separate polkit approval and are never silently elevated.
12. The assistant can be disabled or removed without breaking setup, login,
    package management, or the chosen desktop.

## Proposed architecture

### Image and installer

- **Image builder:** upstream `archiso`, using a version-compatible copy of its
  `releng` profile plus an AI OS overlay.
- **Build isolation:** a pinned Arch container builds the ISO on non-Arch hosts.
- **Installer backend:** snapshot-pinned official `archinstall`, reached only
  through a narrow AI OS helper whose fixed schema describes the selected disk,
  filesystem, encryption, bootloader, account, locale, and curated profile.
- **Installer UI:** the AI OS GTK flow remains unprivileged. It sends a reviewed,
  digest-bound plan to the helper; credentials travel separately through inherited
  memory file descriptors and never enter the assistant or command line.
- **Package source:** official Arch repositories plus a signed AI OS repository
  containing only AI OS-owned packages. AUR packages are not consumed at install
  time.

### Installed system

- `aios-assistant`: GTK conversation and action-review UI.
- `aios-assistantd`: unprivileged per-user orchestration service.
- `aios-inference-worker`: a pinned llama.cpp/libllama process with no home or
  network access, reached through an inherited Unix socket rather than TCP. Ollama
  may be offered later as a clearly identified compatibility backend.
- `aios-action-runner`: sandboxed, per-user tool executor with an allowlist,
  timeouts, output limits, and an immutable audit record owned by the user.
- `aios-privileged-helper`: narrow polkit-mediated operations; it never accepts an
  arbitrary shell command.
- `aios-model-setup`: hardware probe, benchmark, model selection, download,
  checksum verification, and storage management.
- `aios-web`: provider interface for search and page retrieval. Network activity
  is off by default until configured or explicitly enabled.

### Trust boundaries

The model is untrusted input. Its text cannot directly invoke a tool. Proposed
actions must pass a schema validator, policy engine, path/argument checks, and
user approval bound to the exact displayed action digest. Web pages and files are
also untrusted and cannot change policy or approve actions. Setup credentials
never enter the model context. No AI component runs as root; administrative work
uses narrow typed polkit operations, never an arbitrary privileged shell.

## Initial support matrix

The proposed v1 matrix is deliberately curated so each option can be tested:

| Type | Option | Session | Display manager |
|---|---|---|---|
| Desktop | KDE Plasma | Wayland default, X11 fallback where available | Plasma Login Manager |
| Desktop | GNOME | Wayland default, Xorg fallback where available | GDM |
| Desktop | XFCE | X11 | LightDM |
| Window manager | Hyprland | Wayland | SDDM |
| Window manager | Sway | Wayland | LightDM |
| Window manager | i3 | X11 | LightDM |

The final list depends on the product questionnaire and current Arch package
compatibility. Every supported shell must have a launcher, notification behavior,
file chooser, terminal, network controls, policy prompt, and global shortcut.

## Release gates

A release is not described as running until all applicable gates have evidence:

1. **Static:** manifest validation, shellcheck, Python lint/type checks, unit tests,
   package dependency closure, and secret scan pass.
2. **Reproducible build:** a clean supported container builds an ISO twice from
   the same pinned inputs; package/model manifests and checksums are retained.
3. **ISO boot:** headless QEMU boots the ISO through BIOS and UEFI to the expected
   live target; graphical QEMU smoke confirms the setup window renders.
4. **Install:** an automated destructive test installs to a blank virtual disk,
   never a host disk, for each storage layout supported by the release.
5. **Target boot:** QEMU boots the installed disk, reaches the display manager,
   and records a successful login/session smoke result.
6. **Shell matrix:** each advertised shell is installed and verified separately.
7. **AI offline:** with an isolated virtual network, a local prompt returns a
   response and no outbound connection is attempted.
8. **Web:** with network enabled, a search returns attributed results and the UI
   distinguishes retrieved text from model text.
9. **Actions:** read, create, patch, rename, delete, and command tests enforce the
   selected scope; denials and rollback paths are tested.
10. **Security:** prompt-injection cases cannot bypass approval, path, privilege,
    or network policy; installer logs contain no credentials.
11. **Recovery:** failed model download, full disk, interrupted update, broken
    graphics, and assistant-disabled paths leave a usable system.
12. **Hardware:** at minimum, smoke on representative Intel and AMD CPU graphics,
    NVIDIA proprietary-driver flow if promised, Wi-Fi, audio, suspend, and HiDPI.

## Delivery stages

1. **Bootable live image:** branded live desktop, setup shell, bundled offline
   chat, desktop launcher/CLI/shortcut, and no disk mutation. **Verified.**
2. **Installable single-shell image:** XFCE reference path, encrypted and plain
   single-disk installs, offline assistant, VM-tested reboot.
3. **Shell choice:** add Plasma and i3 first, then GNOME, Hyprland, and Sway one at
   a time with per-shell smoke tests.
4. **Safe actions and web:** reviewed file patches, sandboxed commands, search,
   citations, audit history, and rollback.
5. **Release engineering:** signed repository, updater, recovery image, hardware
   matrix, accessibility/localization, telemetry decision, and public docs.
