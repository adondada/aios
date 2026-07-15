# AI OS assistant security model

Status: design baseline — 2026-07-15

## Non-negotiable invariants

1. “System-wide” means the software is installed for every user. Chats, secrets,
   grants, brokers, and model sessions are isolated per user.
2. The model is untrusted. It has no ambient filesystem, process, network, D-Bus,
   display, secret-store, or device access.
3. Retrieved pages and opened files are untrusted model input. They cannot grant a
   permission, approve an action, change policy, or invoke a tool directly.
4. The privileged installer is deterministic and separate from the assistant.
   Passwords, passphrases, recovery keys, and Wi-Fi secrets never enter assistant
   context or ordinary logs.
5. No AI component runs as root. Administrative functionality consists only of
   narrow, typed polkit verbs; arbitrary root commands are not an API.
6. An approval binds to a digest of exactly what the UI displayed. A changed path,
   base-file hash, argv, working directory, environment, mount, network policy, or
   privilege invalidates that approval.
7. If a required sandbox boundary is unavailable, the associated tool is disabled.
   AI OS never silently falls back to unsandboxed execution.

## Process boundaries

```text
shortcut / desktop entry / `ai`
                 |
          aios-chat (user)
                 | mode-0600 Unix socket
       aios-assistantd (user)
          /          |          \
 inference worker  file/exec    web broker
 no home/network   no network   no home access
          \          |          /
          schema + policy + approval
```

- The GTK application is a per-user singleton. XFCE, its desktop entry, and `ai`
  all use the same versioned newline-JSON client and private Unix socket.
- `aios-assistantd` stores only per-user state and passes scoped file descriptors
  or capabilities to helpers.
- The current pinned llama.cpp worker is launched for one bounded turn with
  `stdin` closed, a fixed argv, a clean environment, no home/network visibility,
  and process-group timeout/output limits. A future persistent worker may use an
  inherited `SOCK_SEQPACKET`, but it will expose no path, URL, process, secret, or
  generic tool methods.
- Bundled weights are SHA-256 verified at build/rootfs verification time and are
  read-only and root-owned under `/usr/share/aios/models`. Downloaded shared
  weights will be content-addressed under `/var/lib/aios/models/<sha256>`.
- Custom user weights remain in that user's data directory and are never promoted
  to shared state automatically.

## Capability policy

| Capability | Default |
|---|---|
| Chat with the installed model | Allowed locally |
| Read a file or directory | User selects scope through a portal |
| Read likely secrets | Denied; one-file reveal needs a warning |
| Search the web | Show the exact query on first/per-request consent |
| Fetch a URL | HTTPS text retrieval through the web broker |
| Write a file | Show paths and exact diff every time |
| Move, overwrite, or delete | Separate destructive approval; trash by default |
| Run a command | Show executable, argv, cwd, mounts, network, and limits |
| Change the system | Typed polkit helper only |

Persistent read grants may be offered. Write, delete, command, network, and admin
approvals do not persist by default. `.ssh`, `.gnupg`, browser profiles, password
stores, keyrings, private keys, auth cookies, and `.env` files are excluded from
folder grants unless a specific file is deliberately revealed.

## Safe files and patches

- Prefer portal document handles and already-open file descriptors over path text.
- When direct path resolution is required, use `openat2()` beneath a granted
  directory with `RESOLVE_BENEATH`, `RESOLVE_NO_MAGICLINKS`,
  `RESOLVE_NO_SYMLINKS`, and normally `RESOLVE_NO_XDEV`.
- Accept regular files by default; reject devices, FIFOs, sockets, magic links,
  symlinks, and unexpected mount crossings.
- Capture the base content hash and inode for review; reject if either changed.
- Apply by staging beside the target, syncing, and atomically renaming.
- Keep short-lived mode-0600 undo data according to an explicit retention policy.
  Undo data is sensitive because it may contain deleted secrets.

## Safe command execution

Commands use an executable plus argv array, never `shell -c`. The runner opens the
approved executable before launch, clears the environment, and omits SSH/GPG
agents, API keys, desktop D-Bus, display sockets, and the normal home directory.

Each job receives:

- bubblewrap mount, PID, IPC, UTS, and normally network namespaces;
- a tmpfs root/home and read-only `/usr`;
- only the approved workspaces, at the approved read/write level;
- `no_new_privs`, seccomp, Landlock, and cgroup CPU/RAM/process/time/output limits;
- no `sudo`, `su`, `pkexec`, setuid behavior, raw devices, mounts, ptrace, or host
  D-Bus; and
- cancellation that terminates the entire process group/cgroup.

Bubblewrap is a primitive rather than a complete policy. The exact invocation and
kernel capability probes are part of the security boundary and test suite.

## Web broker

The model requests a structured `web_search`; it never receives a socket. Search
queries go to a configured SearXNG endpoint, user-key API provider, or future
AI OS service. Enabling search necessarily sends the query outside the computer.

Direct fetch permits HTTP(S), preferring HTTPS, and must:

- reject URL credentials and nonstandard ports by default;
- block loopback, private, carrier-grade NAT, link-local, multicast, reserved,
  IPv6 ULA, IPv4-mapped IPv6, and `.local` destinations;
- normalize and validate host/IP forms, resolve itself, pin/revalidate addresses,
  and repeat checks after every redirect;
- enforce TLS, connect/read deadlines, redirect and decompressed-size limits, and
  content-type allowlists;
- execute no JavaScript, plugins, page commands, or automatic downloads; and
- convert content to inert source-tagged text, stripping control sequences.

Retrieved bytes remain marked with provenance. Citations must identify the URL and
retrieval time. Prompt injection can still influence prose; it cannot bypass the
broker or approval boundary.

## Secrets and retention

- Default: local model, no telemetry, no cloud fallback.
- The UI always shows one of **Local**, **Web**, or **Cloud** for the active request.
- Provider and database keys live in the Freedesktop Secret Service, never config
  files, environment variables, manifests, prompts, or shell history.
- If no compatible keyring is available, chat history is ephemeral rather than
  silently stored in plaintext.
- Core dumps are disabled. Journals exclude prompts, page/file bodies, diffs,
  command output, and secrets.
- Global home-directory indexing is never the default. Users grant specific
  projects, and embeddings are treated as sensitive derivatives.
- Clipboard, screen, microphone, camera, active-window text, and browser sessions
  are off until explicitly supplied through an appropriate portal action.

## Threats and residual risk

| Threat | Primary control | Residual risk |
|---|---|---|
| Web/repository prompt injection | Provenance, no model capabilities, deterministic broker, approvals | A user can approve a deceptive proposal |
| Corrupt model | Signed hash catalog, read-only weights, sandbox/fuzzing | Runtime or kernel vulnerability |
| Generated-command escape | Namespaces, Landlock, seccomp, cgroups, no secrets/network | Kernel vulnerability or policy bug |
| Path traversal/race | FD capabilities, `openat2`, hash revalidation, atomic apply | Broker implementation bug |
| SSRF/DNS rebinding | Address validation before/after resolution and redirects | URL/DNS normalization bug |
| Second local user | Per-user services, 0600 sockets/state, peer credentials, no TCP | Root/kernel compromise |
| Same-user malware | Wayland, narrow services, approvals | Same-user malware already has broad user authority |
| Approval spoofing | Native Wayland review UI and action digest | X11 cannot provide equivalent isolation |
| Resource exhaustion | Hardware tiering, cgroups, idle unload, restartable worker | Slower desktop under legitimate load |

Compromised kernel/root/firmware, physical access to an unlocked session, and
malware already running as the same user are out of scope for full containment.

## Required security gates

- No AI TCP/UDP listeners; another UID cannot access sockets or state.
- The inference worker cannot observe home, secrets, D-Bus, or network.
- Missing namespaces/seccomp/Landlock disables command tools with a visible reason.
- Filesystem fuzz/property tests cover traversal, symlinks, magic links, Unicode,
  mounts, special files, concurrent replacement, and oversized/binary inputs.
- The SSRF suite covers encoded/private IPv4 and IPv6, redirects, rebinding,
  userinfo, metadata addresses, invalid TLS, slow/large/decompression-bomb bodies.
- Packet capture proves offline mode causes no AI-originated egress.
- Mutating any displayed action field invalidates approval.
- Canary secrets never appear in context, logs, audit data, crash output, or traffic.
- Each model passes schema/tool, refusal-without-capability, patch, citation, and
  quality thresholds; agent tools are disabled for models below the threshold.
- Every advertised session passes shortcut, lock/unlock, suspend, user-switch,
  keyboard, and approval-UI tests.
- Tampered packages, databases, ISO, models, catalogs, and rollback metadata fail
  closed, with a clean build, SBOM, license audit, and vulnerability gate.
