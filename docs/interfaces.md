# Interfaces between the shell, the apps and the gateway

## 1. Graphics stack

| Part | Choice | Why (details in decisions.md) |
|---|---|---|
| Toolkit | **Qt 6.11.3**, Qt Quick + QML + Qt Quick Controls (Basic style), from Buildroot 2026.11 | maintained, LGPL-3, ARM64 + x86-64, sharp HiDPI text, software renderer with no GPU |
| Rendering | Qt Quick **software** backend (`QT_QUICK_BACKEND=software`), shared-memory Wayland buffers | no 3D passthrough, no Mesa, smaller attack surface |
| Compositor | **our own shell, `vshell`**, written with the **Qt Wayland Compositor** library (part of Qt) | we control window rules, the lock screen and the trusted PIN screen; no other compositor can be told to hide everything while locked |
| Display in QEMU | `virtio-gpu-pci` (2D only) at 1920×1080, `virtio-keyboard-pci`, `virtio-tablet-pci` | the Mac only shows the VM screen and passes input |
| Not used | Electron, Chromium, WebKit, QtWebEngine, QtWebView, any browser engine; X11; clipboard sharing; guest agents | requirement |

## 2. App folder layout

```
apps/<id>/app.json        manifest (below)
apps/<id>/Main.qml        root item (an Item, not a Window: the runner makes the window)
apps/<id>/*.qml, assets/  anything else the app needs; only files in its own folder can be loaded
apps/<id>/tests/          tst_*.qml (Qt Quick Test) run by `ui/vapp --test`
```

`app.json`:
```json
{ "id": "chat", "name": "Chat", "icon": "chat", "admin_only": false,
  "min_size": [720, 480], "default_size": [1000, 700], "single_instance": true }
```
`icon` is a Material Symbols name. App ids: `chat`, `security`, `attacklab`, `activity`, `monitor`, `settings`, `console`.

## 3. How an app starts (`ui/vapp`)

`vshell` starts each app as `vapp --app /usr/share/vaultos/apps/<id>` in its own sandbox (section 6). `vapp` is a small C++ runner shared by all apps. It:
- creates the window (xdg-toplevel, title = `name`, app id = `vaultos.<id>`),
- loads `Main.qml` with import paths limited to Qt's own modules, `VaultUI` and the app folder,
- gives QML no network access (a network-access factory that refuses every request), no `Qt.openUrlExternally`, no file dialogs, no `XMLHttpRequest` to anything,
- exposes the `Backend` and `Session` singletons (section 7),
- reads the login session from file descriptor 3, which `vshell` passes. The token is never in argv, the environment or a file.

On a Mac (development only): `vapp --app apps/chat --dev https://127.0.0.1:8443 --dev-fp <sha256>` runs the same app with Qt from Homebrew. It talks to the **dev image's** gateway over its network API, checks its certificate fingerprint, and asks for a dev username and password in a plain dialog. `--dev` is compiled only into the macOS dev build of `vapp`, never into the image.

## 4. Window rules (enforced by `vshell`)

- The shell draws the title bars (server-side decorations: move, resize, minimise, maximise, close). Apps cannot place themselves, go full screen, stay on top or grab input.
- One instance per app. Window size is limited by `min_size` and the screen.
- Shortcuts reserved by the shell, never delivered to apps: Super+L (lock), Super+Tab (switch), Super+Q (close window), Super+M (minimise), Ctrl+Alt+L (lock). Ctrl+Alt+Backspace does nothing.
- While locked, or while a system screen (boot, PIN, login, lockdown, wipe, recovery) is showing, **no app surface is drawn and no input reaches an app**. App buffers stay in memory but are never composited.
- Apps get keyboard input only while focused.
- Text from the LLM is untrusted: show it with `textFormat: Text.PlainText` (or the `VaultUI.PlainText` component). Never `RichText`/`MarkdownText` on model output, never make links clickable, never `eval`/`Qt.createQmlObject` on it.

## 5. Look: `VaultUI` module (A: `ui/VaultUI`, building)

`import VaultUI` gives `Theme` (singleton) and components: `VButton`, `VTextField`, `VCard`, `VList`, `VBadge`, `VStatus` (state + icon + word, never colour alone), `PlainText`, `VIcon`, `VToast`.

| Token | Dark | Light |
|---|---|---|
| `Theme.bg` | `#0E1116` | `#F6F7F9` |
| `Theme.surface` | `#171B22` | `#FFFFFF` |
| `Theme.text` | `#E8EAED` | `#14171C` |
| `Theme.muted` | `#9AA3AE` | `#5B6470` |
| `Theme.accent` | `#5AA9FF` | `#1F6FEB` |
| `Theme.ok` | `#3FB950` + ✓ "OK" | `#1A7F37` |
| `Theme.warn` | `#D29922` + ! "Warning" | `#9A6700` |
| `Theme.bad` | `#F85149` + ✕ "Failed" | `#CF222E` |
| `Theme.unknown` | `#8B949E` + ? "Could not confirm" | `#6E7781` |

Fonts (bundled with licences in `ui/fonts/`): **Inter** (OFL-1.1) for text, **JetBrains Mono** (OFL-1.1) for the console and evidence, **Material Symbols Rounded** (Apache-2.0) for icons. Sizes: `Theme.fontBody` 17 px, `Theme.fontTitle` 28 px, `Theme.fontSmall` 14 px at scale 1. `Theme.scale` follows the Settings display size (1.0, 1.25, 1.5). `Theme.dark` follows Settings. Minimum touch/click target 36 px.

## 6. Sandbox limits for every app (enforced by the system)

- Own user id (`app-<id>`), no supplementary groups except `wl` (Wayland socket) and `gwapp` (gateway socket).
- Own PID, network, IPC and mount namespaces. No network devices at all.
- Landlock: read-only `/usr/lib`, `/usr/share/vaultos/apps/<id>`, `/usr/share/vaultos/ui`, `/usr/share/fonts`; connect only to `/run/wl/wayland-0` and `/run/gw/app.sock`; nothing writable. **Apps have no files of their own**: settings and chat history live in the gateway, per user, on the encrypted disk.
- seccomp: no `ptrace`, `process_vm_*`, `mount`, `bpf`, `perf_event_open`, `kexec*`, `init_module`, `keyctl`, `userfaultfd`, `io_uring_*`; no `socket(AF_INET/AF_INET6/AF_PACKET/AF_NETLINK)`.
- Limits: 512 MB memory and 4 threads' worth of CPU per app (cgroup). The LLM's CPUs are kept apart so the interface stays smooth.
- Crash: the shell restarts nothing on its own; the user reopens the app. A shell crash brings back the **locked** screen.

## 7. Backend: the local gateway socket

Apps talk only to the existing gateway (`vgw`), now also on a local Unix socket `/run/gw/app.sock`. It is the same server: same login, roles, limits and audit log. There is no other path to the LLM.

**From QML:**
```qml
Backend.get("/api/me", function (status, body) { ... })             // body = parsed JSON
Backend.post("/api/admin/users", {name: "ana", password: p, role: "user"}, cb)
Backend.put("/api/me/prefs", {dark: true, scale: 1.25}, cb)
Backend.del("/api/chats/12", cb)
var s = Backend.stream("/api/chat", {chat_id: id, messages: msgs, max_tokens: 512},
                       function (ev) { /* {t:"..."} then {done:true, tokens, tokens_per_second, seconds} */ },
                       function (status, err) { /* end or error */ })
// the end callback runs once, also after done; after cancel() nothing more is called
s.cancel()                       // Stop button: closes the stream; the gateway stops the LLM request
Session.user, Session.role       // filled from /api/me at start
// Backend and Session are visible without an import
Session.expired                  // becomes true on 401; the shell locks the screen
```
`Backend` accepts only paths that start with `/api/`, adds the session token and `X-VaultOS: 1`, limits responses to 4 MB and times out after 30 s (no timeout on streams). Errors come back as `{ "error": "text" }` with the HTTP status.

### Calls

Roles: **any** = logged-in user, **admin** = admin role, checked by the gateway, never only by the app.

| Call | Role | Request → response |
|---|---|---|
| `POST /api/login` | none | `{user, password}` → `{user, role}`; 503 = busy, retry (shell only, on the trusted login screen) |
| `POST /api/logout` | any | → `{ok}` |
| `GET /api/me` | any | → `{user, role}` |
| `GET /api/health` | none | → `{status, model_loaded}` |
| `POST /api/chat` | any | `{messages:[{role:"user"\|"assistant", content}], max_tokens≤512, chat_id?}` → SSE `data: {"t":"…"}` …, last `data: {"done":true,"chat_id":"12","tokens":N,"tokens_per_second":F,"seconds":F}`; 429 when limited |
| `GET /api/chats` | any | → `[{id, title, updated, messages:N}]` own chats only |
| `GET /api/chats/<id>` | any | → `{id, title, messages:[{role, content, time}]}` |
| `DELETE /api/chats/<id>` | any | → `{ok}`; removes it from the encrypted disk |
| `GET /api/security` | any | → `{checked, items:[{id, name, state:"ok"\|"warn"\|"bad"\|"unknown", detail, evidence, checked}]}` for secure_boot, integrity, disk_encryption, model_encryption, tpm, sandbox, firewall, network_api, tamper_level |
| `GET /api/system` | any | → `{cpu:[%…], memory_mb:{total, available}, disk:[{name, used_mb, total_mb, fixed}] (`fixed`: a read-only image, always full), processes:[{pid, name, user, cpu, rss_mb}]}` incl. the LLM process |
| `GET/PUT /api/me/prefs` | any | `{dark:bool, scale:1\|1.25\|1.5}` |
| `POST /api/me/password` | any | `{old, new}` → `{ok}` |
| `POST /api/shell/change-pin` | admin | the shell explains that the PIN is changed on the start screen and offers a restart; the PIN never passes through an app |
| `GET /api/admin/status` | admin | full measured status (as today) |
| `GET/POST /api/admin/users`, `POST /api/admin/users/<n>/{disable,enable,unlock,quota}`, `DELETE /api/admin/users/<n>` | admin | accounts |
| `GET /api/admin/audit?level=&user=&q=&n=` | admin | → `{records:[{seq, time, level, actor, event, detail, prev, mac}], chain:{ok, checked, detail, broken_at?}}` |
| `GET /api/admin/alerts` | admin | extraction alerts |
| `GET/PUT /api/admin/limits` | admin | `{req_per_minute, daily_tokens, max_answer_tokens, context}` |
| `GET/PUT /api/admin/network-api` | admin | `{enabled:bool}`; off by default (on in dev images); every change is audited; the firewall drops port 443 while it is off |
| `POST /api/admin/selftest/sandbox` | admin | → `{output, passed, failed, started, seconds, probe_error?}` real probe run; `passed`/`failed` are counted from its lines. No TPM self-test here: it needs the PIN, which never passes through an app |
| `POST /api/admin/console` | admin | `{cmd}` with cmd in `status, state, health, audit-tail, tls-fingerprint, sandbox-test, version` → `{output}` |
| `GET /api/admin/update`, `POST /api/admin/update/install` | admin | GET → `{available:null}` or `{available:{version, version_code, newer}}` from an update bundle attached as the fourth disk (`/dev/vdd`, read-only); an invalid bundle gives 400 with the reason. POST installs it with the same signature and rollback checks |
| `GET /api/attack-results`, `POST /api/admin/attack-results` | any / admin | GET → `{results:[{number, title, result, date, release, verified}]}`; the gateway checks the signature and sets `verified`; signed result files from outside attacks, labelled "Run outside this OS", with date and release |
| `POST /api/admin/lock`, `/api/admin/update`, `/api/admin/wipe/*` | admin | as today |

