# AI OS product questionnaire

Answer only the numbered items you care about; `default` accepts every proposed
answer. Items with **BLOCKING** materially change the first installer/image.

## 1. Audience, hardware, and distribution

1. **BLOCKING:** Primary user: beginners, developers, creators, gamers, privacy
   users, enterprise, accessibility users, or a mix? **Proposed:** general desktop
   users with an optional developer mode.
2. **BLOCKING:** First architecture: x86-64 only, x86-64 plus ARM64, or another?
   **Proposed:** x86-64 first.
3. Minimum hardware you want to promise: RAM, CPU age/features, storage, and GPU?
   **Proposed:** 8 GB RAM, 4 modern x86-64 cores, 35 GB free; a reduced 4 GB tier.
4. Must NVIDIA proprietary drivers be first-release quality? What about Intel Arc,
   AMD ROCm, laptops with hybrid graphics, Apple hardware, or virtual machines?
5. Is this a public downloadable distro, a personal image, an OEM product, or an
   internal prototype? May it redistribute model weights and proprietary firmware?
6. Do you want a rolling release aligned with Arch, delayed snapshots, or named
   stable releases? **Proposed:** tested monthly snapshots plus opt-in fast track.

## 2. Installation and boot

7. **BLOCKING:** Should setup be a polished graphical installer, a keyboard-first
   TUI, or both? **Proposed:** GTK graphical flow plus a recovery TUI.
8. **BLOCKING:** Must installation work fully offline? **Proposed:** small offline
   image plus an online hardware-matched model download; later offer a full image.
9. Which storage paths must v1 support: erase disk, alongside Windows, manual
   partitions, RAID, LVM, Btrfs subvolumes, ZFS, network install, or OEM mode?
10. Encryption: optional LUKS2, on by default, mandatory, TPM unlock, FIDO2, or
    recovery key? **Proposed:** recommended LUKS2 with recovery key.
11. Boot support: UEFI only, UEFI plus legacy BIOS, Secure Boot, custom-key Secure
    Boot, or Microsoft-signed shim? **Proposed:** UEFI+BIOS developer image; plan a
    signed Secure Boot release after key ownership is decided.
12. Should setup offer dual boot and resize existing partitions, or only consume
    unallocated space? Partition resizing greatly expands destructive test scope.
13. Filesystem default: Btrfs with snapshots, ext4, or user choice? **Proposed:**
    Btrfs with a straightforward subvolume layout and ext4 fallback.
14. Bootloader preference: systemd-boot, GRUB, Limine, or automatic? **Proposed:**
    systemd-boot on UEFI and GRUB for BIOS/complex dual boot.
15. Account model: password, passwordless with FIDO, root disabled, autologin demo,
    enterprise identity, or multiple users? **Proposed:** root locked, one sudo user.
16. Locales and accessibility required for first release? Include screen reader,
    high contrast, magnifier, on-screen keyboard, and non-Latin input requirements.

## 3. Desktop and window-manager experience

17. **BLOCKING:** Which options must appear in v1? Proposed set: Plasma, GNOME,
    XFCE, Hyprland, Sway, and i3.
18. Does “pick window manager and desktop environment” mean choose one complete
    shell, choose both independently, or install several sessions? **Proposed:** one
    primary shell; advanced users may select extras later.
19. Should every shell be visually identical, lightly branded, or stay close to
    upstream defaults? **Proposed:** consistent wallpaper/colors/assistant surface,
    otherwise upstream behavior.
20. Which default apps: browser, terminal, files, editor/IDE, office, mail, media,
    screenshots, backup, app store, gaming, and container tools?
21. Package UI: Discover/GNOME Software, a neutral AI OS app center, terminal only,
    Flatpak, AUR helper, AppImage support? **Proposed:** pacman + Flatpak UI; AUR is
    explicitly advanced and unsupported by the base installer.
22. Global assistant shortcut? **Proposed:** `Super+Shift+A`; launcher entry and
    `ai` terminal command always work. Voice wake word is separate.
23. Should the assistant be a floating panel, centered palette, side panel, normal
    window, tray item, or all of these? **Proposed:** centered palette expanding to
    a normal window, with no always-running tray requirement.
24. Do you want touch/tablet support, multi-monitor rules, HDR, gaming/VR, or remote
    desktop to be release requirements?

## 4. Local model and AI behavior

25. **BLOCKING:** Must all chats stay local, or can users opt into cloud models?
    **Proposed:** local by default; optional provider keys stored in Secret Service.
26. **BLOCKING:** Maximum ISO size and model download size? This determines whether
    setup can truly chat offline. **Current provisional build:** bundle a 491 MB
    0.5B quantized setup/chat model; offer better 4B/8B/14B+ tiers after install.
27. Optimize for weakest supported hardware, best answer quality, coding ability,
    multilingual ability, or response speed? Rank these.
28. Any required or forbidden model families/licenses/countries of origin? Who will
    review model licenses and redistribution terms for releases?
29. Runtime choice: native llama.cpp worker, Ollama, LocalAI, multiple runtimes, or
    no preference? **Proposed:** isolated llama.cpp worker first; Ollama optional.
30. Should the OS automatically benchmark CPU/GPU/RAM and recommend a model? May it
    auto-download, or must the user confirm size/license first?
31. Keep chat history: never, per-chat opt-in, local encrypted database, or sync?
    **Proposed:** local history on by default with private-chat and delete controls.
32. Should chats be indexed for semantic recall? If yes, per-folder, per-project,
    or globally? **Proposed:** off until the user adds a scope.
33. Voice input/output, screen understanding, image input/generation, OCR, clipboard
    monitoring, notifications, or camera access? Which belong in v1?
34. Should the AI proactively suggest help or only act after invocation? **Proposed:**
    user-invoked only; optional non-AI health notifications.
35. Persona/tone and product language? Should it identify its model and limitations?
36. Should users be able to install custom models, prompts, tools, and MCP servers?
    How should third-party tools be trusted and updated?

## 5. Web, knowledge, and privacy

37. **BLOCKING:** Search provider: user-supplied SearXNG, hosted AI OS search,
    Brave/Bing/Google API, browser-only search, or another? **Proposed:** SearXNG
    interface plus configurable API providers; no scraped unofficial endpoint.
38. Web policy: never, ask each time, enabled per chat, or always enabled? **Proposed:**
    ask per request until the user changes it.
39. Must answers display clickable citations and retrieval timestamps? **Proposed:**
    yes, and quoted/retrieved content remains visibly distinct.
40. May the assistant fetch arbitrary URLs, execute JavaScript, log in to sites,
    download files, or use the current browser session? **Proposed:** plain fetch by
    default; browser control is a separately approved capability.
41. Content filters, parental controls, enterprise proxy/CA, Tor, VPN, DNS privacy,
    and regional restrictions required?
42. Telemetry/crash reports: none, opt-in, anonymous default, or managed policy?
    **Proposed:** none initially; later explicit opt-in.
43. What privacy statement and data-retention promise may AI OS make? Who is the
    legal publisher/data controller?

## 6. Files, commands, and automation

44. **BLOCKING:** Default file scope: selected files only, chosen folders, entire
    home, or full system? **Proposed:** selected files/folders; remembered grants are
    visible and revocable.
45. **BLOCKING:** Approval model: approve every action, approve a shown batch, allow
    for this chat/folder, or autonomous mode? **Proposed:** diff/command approval
    every time; explicit time-limited project grants later.
46. Must every edit have automatic backup/undo? How long are snapshots retained?
    **Proposed:** atomic write plus patch history; Btrfs snapshot before system work.
47. Which command classes can be proposed: builds/tests, package installs, system
    services, networking, containers, SSH, Git pushes, email/messages, purchases?
48. Should AI OS support a terminal-agent mode? If so, interactive PTY, long-running
    jobs, background tasks, cancellation, resource caps, and network toggles?
49. May it edit root-owned files? **Proposed:** only through narrow, typed helpers
    or a displayed temporary copy/diff followed by separate polkit authorization.
50. Should delete operations move to trash, require typed confirmation, or allow
    permanent deletion? **Proposed:** trash; permanent/recursive deletion gets a
    stronger confirmation.
51. Sandbox preference: bubblewrap/systemd, containers, VMs, or selectable tiers?
    **Proposed:** bubblewrap plus hardened transient user services; container/VM for
    untrusted project execution.
52. Integrations needed: GitHub/GitLab, email, calendar, Nextcloud, Google Drive,
    local documents, IDEs, package manager, smart home, or phone?
53. Should actions produce a tamper-evident audit log? Who may see/erase it?
    **Proposed:** private local log, user-exportable and user-deletable.

## 7. Security, updates, recovery, and governance

54. Security posture: convenience-first, balanced, privacy-hardened, or enterprise?
    **Proposed:** balanced defaults with a hardened install profile.
55. Update cadence and gating: immediate Arch packages, staged snapshots, manual,
    automatic security updates, rollback on boot failure? **Proposed:** tested
    snapshots, security notifications, Btrfs/pacman rollback tooling.
56. Who owns signing keys, build infrastructure, package repository, domain, update
    endpoints, incident response, and vulnerability disclosure?
57. Should AI OS support reproducible builds, SBOMs, signed provenance, deterministic
    model manifests, and public CI logs? **Proposed:** yes to all as release gates.
58. Recovery: live rescue mode, automatic boot rollback, factory reset, snapshot UI,
    remote support, or OEM recovery partition?
59. Backups: local disk, NAS, cloud, encrypted removable media, or user choice?
60. License for AI OS-owned code and branding? **Proposed:** GPL-3.0-or-later for
    installer/system services, compatible licenses for libraries, separate trademark.
61. Community model: public Git repository, issue tracker, governance, translations,
    contribution policy, code of conduct, security contact?
62. Is the literal name “AI OS” final? It is generic; do you have a logo, colors,
    domain, legal trademark clearance, version scheme, and release codename style?

## Suggested compact reply

You can reply with, for example:

```text
1 developers and creators
3 minimum 8 GB RAM
7 GUI
8 online installer is okay
17 Plasma, XFCE, Hyprland
18 choose one
25 local only
26 ISO up to 8 GB
37 hosted SearXNG
44 chosen folders
45 approve every batch
62 name final; dark blue/white; no logo yet
everything else: default
```
