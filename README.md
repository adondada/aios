# AI OS

AI OS is an Arch Linux-based desktop distribution with a system-wide, local-first
assistant. Its installer lets the user select a desktop environment or window
manager, choose an AI model profile, and set explicit permissions for web and
computer actions.

This repository is new. The unrelated application in `/srv/dualchat3/app` is not
used or modified by this project.

## Target experience

- Boot a hybrid BIOS/UEFI x86-64 live ISO into a graphical desktop.
- Open **AI OS Setup**, with the assistant available beside every setup page.
- Choose one primary shell: Plasma, GNOME, XFCE, Hyprland, Sway, or i3.
- Choose an offline AI profile appropriate for the machine, with an optional
  post-install model download.
- Install to disk, reboot, and open the assistant from a global shortcut.
- Chat offline; explicitly enable web search when desired.
- Preview and approve file edits or commands before they are applied.

## Current state

The model-bearing, non-destructive live milestone is working. A snapshot-pinned
hybrid ISO boots under both BIOS and UEFI in KVM, creates and logs in the `aios`
live user, starts XFCE, and automatically opens the GTK AI OS Setup window. With
the guest network physically absent, both firmware tests also obtain a real answer
from the bundled Qwen model through the sandboxed per-user broker and public `ai`
client, and verify the `Super+Shift+A` binding. Serial logs and framebuffer
captures are retained. The verified 2026-07-15 image is 2,844,164,096 bytes with
SHA-256 `c47955c919f43f6d357969b83bbd818221d19acdb26c7be215d87a3562546f70`.

| Capability | Status |
|---|---|
| Branded BIOS/UEFI live ISO and XFCE session | Implemented and VM-smoke-tested |
| Setup navigation, shell/model choices, permissions review, assistant panel | Implemented; assistant answers locally on every page |
| Disk partitioning and installation | Not implemented; Install is disabled |
| Bundled local model, sandboxed broker, desktop UI, and `ai` CLI | Implemented and offline VM-smoke-tested |
| XFCE global `Super+Shift+A` shortcut | Implemented and VM-smoke-tested |
| Plasma/GNOME/Hyprland/Sway/i3 installed-system paths | Catalogued, not yet built or tested |
| Web search, reviewed file edits, and sandboxed commands | Security design only; deliberately unavailable |
| Signed repository, updates, recovery, hardware matrix | Pending |

Product decisions that change the installable image and model redistribution are
still open. Start with the questionnaire, or answer only the blocking questions
in chat and accept the proposed defaults for everything else:

- [`docs/product-spec.md`](docs/product-spec.md)
- [`docs/decisions.md`](docs/decisions.md)
- [`docs/questionnaire.md`](docs/questionnaire.md)
- [`docs/security-model.md`](docs/security-model.md)
- [`docs/BUILDING.md`](docs/BUILDING.md)

The verified live milestone is not an installable release. The remaining gates
are defined in the product specification.
