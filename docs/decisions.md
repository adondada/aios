# Decision register

Decisions marked **provisional** are safe defaults used to keep implementation
moving and can change after product answers arrive. Decisions marked **required**
follow directly from the stated goal or basic safety constraints.

| ID | Status | Decision | Reason |
|---|---|---|---|
| D001 | required | The product name shown to users is **AI OS**. | Explicit requirement. |
| D002 | required | The base is Arch Linux and the image is built with upstream archiso. | Explicit requirement and the supported Arch image tool. |
| D003 | required | The assistant is usable locally and installed system-wide. | Explicit requirement. |
| D004 | required | File/command actions require an inspectable plan and explicit approval by default. | A local model and retrieved web text are not trusted authorities. |
| D005 | provisional | v1 targets x86-64 PCs; ARM64 is a later image. | Upstream Arch Linux and archiso's primary supported image path is x86-64. |
| D006 | provisional | One shell is selected during installation. | Multiple complete DEs create conflicting defaults and a much larger test matrix. |
| D007 | provisional | XFCE is the first reference install path. | It fits live-image and VM constraints while the shell abstraction is developed. |
| D008 | provisional | A small model is bundled for offline setup; a better model is selected after hardware probing. | This reconciles offline setup with image size and hardware diversity. |
| D009 | provisional | The primary model runtime is pinned llama.cpp behind a per-user Unix-socket broker; the worker receives no interactive stdin and has no network or home access. | Avoids a local HTTP API and isolates runtime churn behind an AI OS protocol. |
| D010 | provisional | Cloud LLMs are disabled by default and optional. | Preserves the local-first promise and user privacy. |
| D011 | provisional | Web access is per-request until the user changes policy. | Makes network disclosure visible and limits prompt-injection reach. |
| D012 | provisional | The global shortcut is `Super+Shift+A`, with per-shell conflict detection and user configuration. | Input methods and desktops commonly reserve simpler combinations. |
| D013 | provisional | Full-disk LUKS2 encryption is recommended, not mandatory. | Strong default without excluding test VMs or specialized layouts. |
| D014 | provisional | Secure Boot is not promised for the first developer ISO. | A redistributable, signed boot chain requires a key and signing/release policy. |
| D015 | provisional | No telemetry is collected in initial builds. | Avoids a privacy surface before ownership and policy are decided. |
| D016 | provisional | The GTK flow will call a narrow AI OS root helper backed by snapshot-pinned `archinstall`; the first enabled path is a whole-disk XFCE install. | Calamares upstream is archived and absent from official Arch repositories, while archinstall is signed in the pinned snapshot and exposes the required storage/account/boot primitives. AI stays unprivileged. |
| D017 | required | Developer images pin the builder digest, dated Arch Archive snapshot, exact archiso version, and build timestamp, and retain builder/live package manifests. | A container digest alone does not pin packages fetched from moving repositories. |
| D018 | required | The live account is created separately from installed accounts and is the only passwordless, full-sudo account. LightDM autologin is granted through a dedicated system group created before login starts. | Keeps developer-media convenience out of installed-system account design and makes the live boot ordering testable. |
| D019 | provisional | The developer ISO bundles the 491,400,032-byte `Qwen2.5-0.5B-Instruct Q4_K_M` GGUF at revision `9217f5db79a29953eb74d5343926648285ec7e67`, SHA-256 `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db`, under Apache-2.0. | It gives every offline setup/desktop boot a small, redistributable baseline while larger hardware-selected models remain future profiles. |
