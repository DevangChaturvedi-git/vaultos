# Admin guide

## Start
`vaultos` opens VaultOS in its own window (`cli/README.md`). Everything below happens inside that window.

## First setup
Choose a PIN (6 to 32 characters) and the first admin account (password of 12 characters or more). There is no
way to recover a forgotten PIN. Then encrypt a model to this device: the serial console command `keys` shows the
device's model key (`age1...`), and on the owner's computer
`vault-tool encrypt-model <model.gguf> <out.vmodel> <age1...> <secrets folder>` makes the file that is attached as the
model disk.

## Every start
Enter the PIN, then log in. Three wrong PINs lock VaultOS down; the next start shows the reason and asks you to
confirm that you have read it. The TPM itself allows 10 wrong PINs, then one try every 5 minutes.

## Desktop
| Do | How |
|---|---|
| Lock | Super+L, Ctrl+Alt+L, or the menu under your name. It also locks after 10 minutes without input |
| Switch window / close / minimise | Ctrl+Tab / Ctrl+Q / Ctrl+M (or with Super) |
| Move, resize, maximise | drag the title bar, drag an edge, double-click the title bar |
| Restart, shut down, log out | the menu under your name |
| Accounts, limits, display, updates, network API | Settings (admin parts only for admins) |
| Change the PIN | on the PIN screen: "Change PIN". The button in Settings explains this and offers a restart |
| See whether the LLM works | "LLM ready" in the bar: it answered its health check within the last 15 seconds. "LLM not ready": it is loading, restarting or does not answer |

## Network API (off by default)
Settings, or `network-api on` on the serial console. Then other computers can use the API on port 443 with TLS 1.3:

| Endpoint | Role | What |
|---|---|---|
| `POST /api/login`, `/api/logout`, `GET /api/me` | any | session cookie (15 min idle, 8 h max) |
| `POST /api/chat` | any | streaming answer (Server-Sent Events) |
| `GET /api/health` | public | state only |
| `/api/admin/...` | admin | accounts, limits, audit log, status, lock, update, wipe order |

All requests that change something need the header `X-VaultOS: 1`. The full list with request and response shapes is
in `docs/interfaces.md`.

## Limits (defaults, Settings can change the first three)
20 requests a minute and 20 000 generated tokens a day per user, 512 tokens per answer. 5 wrong passwords lock an
account for 15 minutes; 20 failed logins from one place in 10 minutes block that place. `unlock-user` on the serial
console clears a locked account.

## Updates
Attach the signed `update.bundle` as the fourth disk of the VM and choose "Install and restart" in Settings (or send it to
`POST /api/admin/update`; on a PC this is the only way, see `docs/x86-64.md`). It is installed next to the running version and started once. If it does not start
correctly, VaultOS returns to the old version by itself and says so on the desktop. Older or changed bundles are
refused.

## Serial console
Fixed commands only, no shell: `help` lists them. `sandbox-test`, `app-test` and `gateway-test` run attack code in the
place of the LLM, of every app and of the network service, and show what it could reach.
