# AgentVault

**A secrets vault for your Tailscale network.** Store your API keys once, on a machine you own. Your apps and AI agents use them over HTTPS, without `.env` files scattered around and, through the proxy, without ever holding a key.

> **Status: early (v0.1.0, the first release).** It works, is well tested and is in daily use. It has not had an independent security audit, and the automatic rotators have so far been tested only against simulated providers (see [Limitations](#limitations)). Report security problems privately: see [SECURITY.md](SECURITY.md).

![The Secrets page: keys with their provider, risk and status, and a "Needs attention" list](docs/screenshots/secrets.png)

**Contents:** [How it works](#how-it-works) · [What it does](#what-it-does) · [What's planned](#whats-planned) · [Quick start](#quick-start) · [Install](#install) · [Use it](#use-it) · [Rotation](#rotation) · [Running it](#running-it) · [Security model](#security-model) · [Limitations](#limitations)

## How it works

```mermaid
flowchart LR
    A["Apps, scripts, AI agents<br/>each with its own token"] -- "HTTPS, only over your tailnet" --> V["AgentVault<br/>one program on your machine<br/>keys encrypted at rest"]
    V -- "the request, with the key attached" --> P["Provider APIs<br/>OpenAI, GitHub, Cloudflare, ..."]
    O["You, in a browser<br/>with your passphrase"] -- "add, rotate, approve, revoke" --> V
```

1. **The vault lives on one of your machines** and listens only on its Tailscale address, so nothing outside your tailnet can reach it. Tailscale tells it which device and person each request comes from.
2. **You manage keys in its web page.** Only your own devices can sign in, and only with your passphrase. The passphrase is the only way to decrypt the keys.
3. **Each app or agent gets its own token**, limited to the keys it needs and the machine it runs on.
4. **Apps call providers through the vault.** A request to `/v1/proxy/OPENAI_API_KEY/v1/models` goes to OpenAI with the key attached on the vault's side, and the key is scrubbed from the reply. An agent can use a key all day and never see it.

## What it does

**Keeps your keys in one place**
- A web page for adding, editing, revealing, importing and rotating keys.
- **Import:** paste a `.env` file or free-form notes. The vault proposes names, links parts that belong together (key ID + secret, login + password), skips duplicates and marks everything as exposed until replaced.
- **Knows what each key is.** It recognises the provider from the key's format (48 providers), asks the provider what the key can do, and writes a plain-English description with a risk rating. With your Anthropic key in the vault, Claude writes the descriptions; **Describe … keys with Claude** in Settings catches up keys added before that.
- **Checks keys every week.** Each key is checked with its provider again weekly, so one that was revoked, expired or ran out of credit shows under Needs attention without you touching it.
- **Owner-only secrets:** passwords and wallet keys can be hidden from every token.

**Lets apps and agents use keys without seeing them**
- **Proxy:** the key is attached on the server and scrubbed from replies.
- **For AI agents:** an MCP endpoint and a Claude skill, so Claude finds and uses your keys with no way to read them. A small helper, `agentvault-cli`, does the same from any shell, and can push to GitHub through the vault with no git credentials on the machine.
- **spandeck stations:** a spandeck terminal asks for a token for each of its machines, and you approve it on the vault's own page.
- **REST API** with everything the web page does.

**Controls who uses what**
- **Scoped tokens**, each limited to:
  - which keys it can use;
  - which machines it works from;
  - optionally, read-only (GET) requests through the proxy.
- **One token per project**, so the log shows who did what and each project can be cut off alone.
- **Revoke instantly**, and remove revoked tokens from the list.

**Keeps keys fresh**
- **Rotation:** automatic for OpenRouter, Cloudflare, Tailscale, Azure and Google; a guided flow with the right link for everything else. Old keys are revoked after a grace period, and every rotation can be undone until then.
- **Needs attention:** keys that are exposed, expired, rejected, overdue or incomplete, most urgent first. Each key's card shows its own warnings too, with **OK** to accept them and **Restore** to bring them back.
- **Exposure reports:** spandeck reports keys it spots in prompts and transcripts, and matches land on your list.

**Shows what happened**
- **Dashboard:** usage per key and per machine, with latency.
- **Tamper-evident audit log.**

**Runs on** Linux (x86_64 and ARM64) and macOS (Apple silicon). It's one Rust program with its database in a single file, and it can unlock itself after a restart (a systemd credential on Linux, your login Keychain on a Mac).

| | |
|---|---|
| ![Rotation page](docs/screenshots/rotation.png) | ![Dashboard](docs/screenshots/dashboard.png) |
| ![Import preview](docs/screenshots/import.png) | ![Tokens page](docs/screenshots/tokens.png) |

## What's planned

In order. The details, decisions and open questions are in [ROADMAP.md](ROADMAP.md).

| | What | Where it stands |
|---|---|---|
| 1 | **Finish the Mac version:** testing with the App Store Tailscale app and the open-source `tailscaled` | The Mac version runs, installs and unlocks itself, with downloads for Apple silicon; tested with the standalone Tailscale app. |
| 2 | **Moving the vault** to another machine: a tested procedure and a command, with tokens kept working | Planned |
| 3 | **A standby vault at a second site.** The standby stays in sync and takes over by itself if the main site loses power or internet. | Designed |
| 4 | **Machine accounts and an SSH agent:** admin passwords kept owner-only, and the vault signing SSH logins so private keys never leave it | An idea, to come back to |

**The standby, in short.** The vault is only reachable while its machine is. The plan is a vault at each site and a small "witness" in a third place:
- The standby copies every change within about a second. The data stays encrypted.
- Exactly one vault is in charge. Taking over needs two of the three votes, so a broken link between the sites can never leave two vaults in charge.
- A site that's cut off keeps working on its own network in a safe, limited mode: listing keys, calling providers, approving and revoking tokens. It merges what it did when the connection is back.
- Rotations and other risky changes happen only on the vault in charge.

## Quick start

1. In the [Tailscale admin console](https://login.tailscale.com/admin/dns), turn on **MagicDNS** and **HTTPS Certificates**.
2. On the Linux machine that will hold the vault, download and install it. Use `aarch64` instead of `x86_64` on ARM:
   ```sh
   curl -LO https://github.com/michaelbaker-dev/agentvault/releases/latest/download/agentvault-x86_64-linux.tar.gz
   gh attestation verify agentvault-x86_64-linux.tar.gz --repo michaelbaker-dev/agentvault   # optional: proves it was built here
   tar -xzf agentvault-x86_64-linux.tar.gz && cd agentvault-x86_64-linux
   sudo ./install.sh
   ```
   On a Mac (Apple silicon), see [On a Mac](#on-a-mac). To build it yourself instead, see [Install](#install).
3. Open the address it prints (`https://<machine>.<tailnet>.ts.net`) on one of your devices and choose a passphrase. Then answer **Y** in the terminal to have the vault unlock itself after a reboot.
4. Add your keys: **Add secret**, or **Import** to paste a whole file.
5. Make a token on the **Tokens** page for each app or agent, and use it as shown in [Use it](#use-it).

## Requirements

- **The vault machine:**
  - Linux with systemd (for example Debian 12+, Ubuntu 22.04+ or Fedora), on x86_64 or ARM64; or a Mac (see [On a Mac](#on-a-mac));
  - `python3` and `curl`, used by the installer;
  - **Tailscale**, signed in, with MagicDNS and HTTPS Certificates turned on for your tailnet;
  - port 443 free on its Tailscale address (another port works too, see [Change the address or port](#change-the-address-or-port)).
- **Your devices:** any device on the same tailnet with a modern browser. The web interface only lets in the Tailscale login that installed the vault.
- **To build from source:** Rust 1.89 or newer and a C compiler (`build-essential` or equivalent).

## Install

**From a release** (no Rust needed): see the [Quick start](#quick-start).

**From source:**

```sh
git clone https://github.com/michaelbaker-dev/agentvault && cd agentvault
cargo build --release
sudo deploy/install.sh
```

The installer checks the requirements first and tells you what to fix. It then:
- creates a `agentvault` system user;
- installs the program and writes `/etc/agentvault/config.toml`, listening on the machine's Tailscale address, port 443;
- gets a real HTTPS certificate from Tailscale and renews it weekly;
- starts the hardened service and offers to turn on [automatic unlock](#unlocking-after-a-reboot).

**Tagged machines.** If the machine is tagged in Tailscale, it doesn't belong to a person, so tell the installer whose vault it is: `sudo AGENTVAULT_OWNER=you@example.com ./install.sh`.

**The passphrase is the only way to decrypt the vault, and it can't be reset. Keep a copy offline.**

### Upgrade

Download the new release (or `git pull && cargo build --release`) and run the installer again. Your keys, settings and automatic unlock are kept.

### Uninstall

```sh
sudo ./uninstall.sh            # removes the service and program; keeps your vault and settings
sudo ./uninstall.sh --purge    # also securely deletes the vault and settings (asks you to confirm)
```

From a source checkout, it's `deploy/uninstall.sh`.

### On a Mac

The vault runs as a background service for your own account, so the installer needs no `sudo`. On an Apple silicon Mac, in Terminal:

```sh
curl -LO https://github.com/michaelbaker-dev/agentvault/releases/latest/download/agentvault-aarch64-macos.tar.gz
tar -xzf agentvault-aarch64-macos.tar.gz && cd agentvault-aarch64-macos
./install.sh                 # install or upgrade
./uninstall.sh [--purge]     # remove (--purge also deletes the vault)
```

Download it with `curl` as shown. The program isn't signed with an Apple developer ID, so a copy downloaded in a web browser is blocked by macOS until you clear its quarantine flag (`xattr -dr com.apple.quarantine agentvault-aarch64-macos`).

From source: `cargo build --release && deploy/macos/install.sh`, and `deploy/macos/uninstall.sh` to remove it.

How it differs from Linux:

| | Mac |
|---|---|
| Address | `https://<your-mac>.<tailnet>.ts.net:9443`. A normal account can't use port 443 on macOS, so the installer picks the first free port from 9443. |
| Runs | While you're logged in (a launchd agent in your session). Keep the Mac logged in, as for any always-on service. |
| Files | `~/Library/Application Support/AgentVault`, logs in `~/Library/Logs/AgentVault` |
| Tailscale | The standalone app from tailscale.com (tested), the App Store app, or the open-source `tailscaled` |
| Automatic unlock | Your passphrase is stored in your login Keychain the next time you sign in on the web page (the installer asks). The vault creates the item itself, so only the vault program can read it without macOS asking you: another program running as you, an AI agent's shell included, gets a prompt instead. After an upgrade, sign in once and it's stored again for the new program. |
| Memory protection | Debuggers can't attach to the vault (`PT_DENY_ATTACH`), and it never writes core dumps. |

Anything running as your account can still reach the vault's files, so on a shared or busy Mac the database's encryption and the Keychain are what protect your keys.

### Unlocking after a reboot

The vault's encryption key lives only in memory, so after a restart it starts **locked**: apps get `503` until it's unlocked. You can sign in after each restart, or have it unlock itself (on a Mac, see [On a Mac](#on-a-mac)):

```sh
sudo /usr/local/lib/agentvault/auto-unlock        # asks for your passphrase, restarts the vault, checks it unlocked
sudo /usr/local/lib/agentvault/auto-unlock off    # back to signing in after each restart
```

The installer offers to run this for you. The passphrase is stored as an encrypted systemd credential (`/etc/agentvault/passphrase.cred`). If the passphrase you type doesn't unlock the vault, the script puts everything back as it was. **Settings** shows whether automatic unlock is on. If you change your passphrase, the Secrets page warns you until you run the script again.

On a machine with a TPM security chip, systemd seals the credential to that chip. Without one, it's protected by a host key that only root can read. Either way, anyone with root on the vault machine can unlock the vault. That's the price of starting unattended.

## Import your keys

Open **Import** and paste a file or choose one. Click **Preview**, check the names and fill in anything marked "Also needs", then click **Import selected**. To see what would happen without running a server:

```sh
agentvault import-preview keys.txt     # every value masked; nothing stored or sent
```

Afterwards, delete the file everywhere it exists (`shred -u keys.txt`). Then replace the exposed keys from the **Rotation** page, or press **OK** on the ones you accept the risk for.

## Rotation

Rotating means swapping a key for a new one, so a copy that leaked stops working. Apps that call providers through the proxy switch over instantly. Apps that fetched the raw value have `grace_hours` (24 by default) to fetch it again before the old key is revoked. Every rotation can be undone until then.

| Provider | How | What the vault needs |
|---|---|---|
| OpenRouter keys | Automatic | An OpenRouter **management key** ([create one](https://openrouter.ai/settings/management-keys)) stored in the vault and set as the key's manager. The vault creates the new key with the same spending limit and deletes the old one. |
| Cloudflare tokens | Automatic (roll) | A token allowed to roll tokens. Create one from the "Create additional tokens" template at [API Tokens](https://dash.cloudflare.com/profile/api-tokens), store it and set it as manager. A token that has that permission itself can roll without one. The old value stops working at once. |
| Tailscale auth keys | Automatic | A Tailscale **OAuth client** with the `auth_keys` scope and a tag ([trust credentials](https://console.tailscale.com/admin/settings/trust-credentials)), stored with its `client_id` field and set as manager. The new key copies the old one's tags. |
| Microsoft Entra (Azure) client secrets | Automatic | The secret's `tenant_id` and `client_id` fields. The app must also be allowed to manage itself: grant it `Application.ReadWrite.OwnedBy` and make its service principal an owner of the application (a one-time admin step). |
| Google API keys | Automatic | A **service account** JSON key with the API Keys Admin role (`roles/serviceusage.apiKeysAdmin`) on the project, stored and set as manager. The new key keeps the old one's restrictions. |
| Anthropic keys | Guided, old key disabled automatically | Anthropic has no API to create keys. Create one at [platform.claude.com/settings/keys](https://platform.claude.com/settings/keys) and paste it. With an Anthropic **Admin key** as manager, the vault disables the old key after the grace period. |
| GitHub | Renews itself | Use a **GitHub App** instead of a personal token: store its private key with `app_id` and `installation_id`. Apps get installation tokens that expire after an hour. |
| Slack | Renews itself | Turn on token rotation for the Slack app (this can't be turned off), then store the refresh token with `client_id` and a `client_secret` part. Bot tokens are refreshed every 12 hours. |
| Tailscale API | Renews itself | Store an OAuth client instead of an API key. The proxy uses hour-long tokens. |
| Everything else | Guided | The **Rotate** button shows the steps and opens the provider's key page. Paste the new key; the vault checks it with the provider, switches over and reminds you to delete the old one. |
| Wallet keys | Can't be rotated | Move the funds to a new wallet. |

When a key is due by its schedule, the scheduler rotates it while the vault is unlocked and `scheduled = true`.

## Use it

Create a token on the **Tokens** page and pick the narrowest preset that works. You can change a token's permissions later with **Edit**, without replacing it. Keep the token in a file or a secrets manager, not on a command line:

```sh
read -rs AGENTVAULT_TOKEN && export AGENTVAULT_TOKEN      # paste the token; it isn't shown or saved in your history

# an app that needs the raw value
curl -s -H "Authorization: Bearer $AGENTVAULT_TOKEN" https://HOST/v1/secrets/DB_PASSWORD/value

# call a provider without ever holding its key
curl -s -H "Authorization: Bearer $AGENTVAULT_TOKEN" https://HOST/v1/proxy/OPENAI_API_KEY/v1/models
```

### From Claude: MCP, a skill, or both

Make a token with the preset **Claude / agents** (list + proxy, GET-only), tied to the machine Claude runs on. Then, in your own terminal:

```sh
ln -s "$PWD/skill/agentvault" ~/.claude/skills/agentvault   # the skill (once per machine)
~/.claude/skills/agentvault/scripts/agentvault-cli setup          # asks for the token without showing it, checks it, saves it, connects MCP
```

Restart Claude Code afterwards. `setup` connects both routes:

| | Claude sees the token? | Works in |
|---|---|---|
| **MCP** | Not directly. The token isn't in Claude Code's settings or on any command line: Claude Code asks the helper for it on each connection. A shell on this machine could still read the token file, so keep that token to list + proxy, pinned to the machine. | Claude Code, Claude Desktop, any MCP client |
| **Skill + helper** | It could read `~/.config/agentvault/token`, so keep that token to list + proxy on one machine, where it can't reveal any key. The helper only sends the token to an https `*.ts.net` address or the one you saved. | Anything with a shell |

**One token per project.** Projects on one machine can share a token, but then the vault's log can't tell them apart and revoking it stops all of them. Instead, make a token for each project and run `agentvault-cli setup --project` inside the project's folder. The helper uses that token whenever it runs in that folder (or below it), and Claude Code's MCP connection for that project uses it too; other folders keep the shared token. Name the tokens after the projects so the log reads clearly.

The skill (`skill/agentvault/`) teaches Claude good habits whichever route is connected:
- use the vault instead of asking you for keys;
- prefer the proxy;
- keep keys out of code, `.env` files and commits;
- make apps fetch keys at runtime.

It also brings a helper, `skill/agentvault/scripts/agentvault-cli` (Python, standard library only), which works on its own too:

```sh
agentvault-cli setup                                 # address + token, checked; connects MCP (--no-mcp to skip)
agentvault-cli setup --project [NAME]                # a token for this folder only (see below)
agentvault-cli check                                 # reachable, unlocked, token works?
agentvault-cli list [word]                           # keys this token may use; no values
agentvault-cli describe GITHUB_TOKEN                 # what it's for, risk, proxy address
agentvault-cli call GITHUB_TOKEN /user               # call the provider through the vault
agentvault-cli call GITHUB_TOKEN /repos/O/R/actions/runs -o runs.json   # save a big reply whole (shown replies stop at 100 KB)
agentvault-cli run OPENAI_API_KEY -- python app.py   # program gets the key; output has it blanked (needs read scope)
agentvault-cli github-push OWNER/REPO               # push this clone's branch through the vault (no git credentials)
```

### With spandeck

spandeck terminals can connect each of their machines (stations) to the vault, so the agents in their panes use your keys through the proxy without ever holding one.

1. In spandeck's Control Deck, click **Connect** on a station, or **Connect all stations**. The station asks the vault for a token; any device on your tailnet could ask, but nothing is issued without you.
2. A small window opens on the vault's own page, showing its address. It says which machine is asking (as Tailscale identifies it) and what the token would allow; you choose the keys it may use and whether it is read-only (the default). Enter your passphrase if you haven't in the last 5 minutes, and approve. The window closes itself.
3. The station collects its token once, with a one-time code, and only from that machine.

A station token can list keys and call providers through the proxy. It can't read a raw value or see owner-only keys, it is pinned to the machine's stable Tailscale ID, and it never expires unless you set rotation for that station in the Control Deck: then spandeck swaps it automatically, with nothing for you to do. Approving a station again replaces its old token; revoke one any time on the Tokens page (`spandeck:<machine>`).

spandeck also reports keys it finds in prompts or transcripts. The vault checks each against your keys, always gives the same reply, and puts any match on your **Needs attention** list.

### Descriptions written by Claude

Add your Anthropic API key to the vault as `ANTHROPIC_API_KEY`. From then on, Claude writes each new key's description (`claude-opus-5-5` at low effort, billed to your Anthropic account; set `model` in `[describe]` to use another model). Without it, the vault uses built-in descriptions. Claude receives only:
- the name and your notes;
- the detected provider;
- what the provider reported about the key.

It never receives the value.

### REST API

| Method | Path | Scope |
|---|---|---|
| GET | `/v1/secrets` | list |
| POST | `/v1/secrets` `{name, value, notes?, tags?, verify?}` | write |
| GET | `/v1/secrets/NAME` | list |
| PATCH | `/v1/secrets/NAME` `{name?, value?, notes?, tags?}` (`proxy` is owner-only) | write |
| DELETE | `/v1/secrets/NAME` | delete |
| GET | `/v1/secrets/NAME/value` | read |
| POST | `/v1/secrets/NAME/describe` | write |
| POST | `/v1/describe-all` (Claude describes every key that has a built-in description) | owner session |
| ANY | `/v1/proxy/NAME/PATH` | proxy |
| POST | `/mcp` | list / proxy |
| GET | `/v1/dashboard?range=24h\|7d\|30d`, `/v1/events`, `/v1/audit/verify`, `/v1/tokens` | owner session |
| POST | `/v1/tokens` `{name, scopes, secrets?, nodes?, proxy_get_only?}` | owner session |
| PATCH | `/v1/tokens/ID` (same fields; takes effect on the token's next request) | owner session |
| DELETE | `/v1/tokens/ID` (revoke) | owner session |
| POST | `/v1/tokens/ID/remove`, `/v1/tokens/remove-revoked` (take revoked tokens off the list; an active token must be revoked first) | owner session |
| POST | `/v1/secrets/NAME/rotate` `{}` (automatic) or `{value, fields?, extras?, skip_check?}` (by hand) | owner session |
| GET | `/v1/rotations`, `/v1/attention`, `/v1/providers` | owner session |
| POST | `/v1/attention/dismiss` `{secret}` (OK: hide its current items until something changes), `/v1/attention/restore` `{secret}` | owner session |
| POST | `/v1/rotations/ID/rollback`, `/v1/rotations/ID/done` | owner session |
| POST | `/v1/import/preview` `{text}`, `/v1/import/commit` `{import_id, items}` | owner session |
| POST | `/v1/token-requests` `{station}` → `{request_id, approve_url, collect_code, expires_at}` | none (your devices and tagged machines) |
| GET | `/v1/token-requests/ID` with header `X-Collect-Code` (or `?code=`) → `pending`, `denied`, or once `{token, scopes, secrets, proxy_get_only}` | none (the machine that asked) |
| GET, POST | `/v1/token-requests`, `/v1/token-requests/ID/approve` `{secrets?, proxy_get_only?}`, `/v1/token-requests/ID/deny` | owner session |
| GET | `/v1/tokens/self`: the calling token's scopes, keys, machines and rotation | any token |
| POST, PUT | `/v1/tokens/self/rotate` → `{token}`; `/v1/tokens/self/rotation` `{every_hours \| null}` | any token |
| POST | `/v1/attention/report` `{value, place?}` → always `202 {"received":true}` | any token |

Secrets made of several parts carry `extras: [{name, value}]` (encrypted) and `fields: {name: value}` (plaintext, owner-only to change). The proxy can send them with `basic:<field>` or `headers:Name={part};Other={value}`.

## Running it

### Back up and restore

Everything is in one database file, `/var/lib/agentvault/data/agentvault.db`. The values inside it are encrypted, so a copy is safe to store anywhere, but it's useless without your passphrase.

```sh
# back up (the vault restarts; with automatic unlock it unlocks itself)
sudo systemctl stop agentvault
sudo cp /var/lib/agentvault/data/agentvault.db ~/agentvault-backup-$(date +%F).db
sudo systemctl start agentvault

# restore
sudo systemctl stop agentvault
sudo install -o agentvault -g agentvault -m 0600 ~/agentvault-backup-YYYY-MM-DD.db /var/lib/agentvault/data/agentvault.db
sudo rm -f /var/lib/agentvault/data/agentvault.db-wal /var/lib/agentvault/data/agentvault.db-shm
sudo systemctl start agentvault
```

A backup opens with the passphrase that was in use **when it was taken**. If automatic unlock has a newer passphrase, sign in with the old one, then run `sudo /usr/local/lib/agentvault/auto-unlock` again.

### Change the address or port

Edit `/etc/agentvault/config.toml` (every option is documented in [config.example.toml](config.example.toml)), then run `sudo systemctl restart agentvault`. For example, `listen = "100.x.y.z:8443"` moves the vault to `https://<machine>.<tailnet>.ts.net:8443`.

### Troubleshooting

| Problem | What to check |
|---|---|
| Can't reach the vault | Is your device on the same tailnet? On the vault machine: `systemctl status agentvault` and `journalctl -u agentvault -n 50`. |
| Apps get `503` / "vault is locked" | It restarted and isn't unlocked. Sign in, or turn on [automatic unlock](#unlocking-after-a-reboot). |
| Certificate warnings in the browser | Run `sudo systemctl start agentvault-cert` and check HTTPS Certificates is on in the Tailscale admin console. |
| "Only the owner's devices can sign in" | Only devices logged in to Tailscale as the owner (`owner` in the config) can sign in. Others use tokens. |
| A token gets `403` | It lacks a scope, the key isn't in its list, or it's used from another machine. Fix it with **Edit** on the Tokens page. |
| Automatic unlock stopped working | You changed your passphrase. Run `sudo /usr/local/lib/agentvault/auto-unlock` again. |
| Forgot the passphrase | It can't be recovered or reset. Restore won't help either; start over with `uninstall.sh --purge`. |

## Security model

| Layer | What it does |
|---|---|
| Network | Binds only to the Tailscale IP. Rejects foreign `Host` headers (DNS rebinding) and cross-origin browser requests. |
| Device identity | Every request is attributed to a tailnet device and user via tailscaled, which WireGuard authenticates and which can't be spoofed. |
| Credential | Every request also needs a scoped token or the owner's web session. Device identity alone isn't enough, because an AI agent on your laptop shares the laptop's identity. |
| Tokens | Scopes (`list`, `read`, `write`, `delete`, `proxy`), secret-name patterns (`OPENAI_*`), optional machine pinning. A pinned token remembers the device's permanent Tailscale ID on first use, so another device that later takes the same name is refused (editing the token resets it). Only the SHA-256 is stored, and tokens are revocable instantly. |
| Web session | Owner's devices only. The passphrase is required. The cookie is `HttpOnly; Secure; SameSite=Strict`, bound to the device's stable Tailscale node ID, and every call also needs a CSRF header. Sessions expire after 15 min idle or 12 h total. |
| Step-up | Using any key through the proxy (REST or MCP), revealing or copying a value, adding a key or changing its value, renaming, importing (preview and commit), creating or editing a token, deleting, and changing a proxy target all need the passphrase entered in the last 5 minutes when done from the web session. A cookie stolen by an agent running as you can list secrets, but can't take them, use them, or test guesses against them. Copied values are cleared from the clipboard after 45 seconds. |
| Encryption | Passphrase → Argon2id (64 MiB) → key-encryption key → root key → a fresh XChaCha20-Poly1305 data key per value version. Each ciphertext is bound to its secret id and version. The root key lives only in memory. **Lock** wipes it. |
| Proxy | Only the owner can change where a key is sent, and editing a key's name or notes never changes its detected provider. Paths can't escape the provider's base URL. A base URL is https, or plain http only to a machine on your tailnet (WireGuard encrypts that traffic): every address its name resolves to must be a tailnet address, and the connection is pinned to the address checked. Only GET/POST/PUT/PATCH/DELETE are forwarded (TRACE would echo the key), and method-override and `Range` headers are stripped. The key is redacted from response bodies and headers, raw, base64-encoded (at any alignment) or URL-encoded; compressed replies are refused because they couldn't be checked. Tokens can be limited to GET requests, which stops POST/PUT/PATCH/DELETE; a few APIs do change things on GET, so GET-only is a strong limit, not a guarantee. Redirects are never followed with the key, and the vault's own headers (`x-agentvault-*`) are never forwarded. Through MCP, a GET redirected to a download link (GitHub's CI logs, for example) is fetched with no credentials, only over HTTPS, and only from public addresses: never the tailnet, local networks or the vault's machine, with the connection pinned to the checked address. |
| Process | Not dumpable (no core dumps, and same-user processes can't read its memory). Runs as its own system user under a strict systemd sandbox. |
| Brute force | 5 passphrase attempts per device per 15 minutes, counted before the check runs, so parallel guesses don't help. Argon2 attempts are capped at 2 concurrent. |
| Owner-only | Secrets marked "only me" (passwords and wallet keys start that way) don't exist as far as tokens are concerned: not listed, not readable, not usable through the proxy or MCP, and not named in duplicate warnings. |
| Owner settings | Only the owner can change who may see a secret, its linked plaintext fields, its provider, its manager, its rotation schedule or its proxy target. Exposing an owner-only secret, changing a manager or proxy, importing, rotating and undoing a rotation all need a fresh passphrase. |
| Rotation | A key set as another's manager becomes owner-only, and rotation refuses a manager that isn't owner-only or isn't the expected kind. Tokens can't change the value of a key that rotates, renews itself or manages another, so they can't steer which key the vault creates or revokes. A rotation stops before creating anything if the old key isn't in the manager's account. Managing credentials go only to their provider's fixed API address; IDs from provider replies are checked before they go into a URL; provider error text is redacted before it's logged or shown. Revocation and undo re-check the rotation under a per-key lock and never touch a key that changed since. A rotation that fails leaves the old key in place (a Cloudflare roll, which replaces the value at once, keeps the new value). |
| Import | Pasted text is parsed in memory. The preview shows only a public prefix and the length of each value, and anything in a label that looks like a password (after words like "password", "pass" or "pin", `user:password` pairs, mixed letters and digits) is hidden from notes and names. The values stay on the server for 30 minutes for the one device that pasted them, and are used up by the commit. |
| Station tokens | A station may ask for a token without a credential, but only from your own devices or tagged machines, and nothing is issued until you approve it on the vault's own page with a fresh passphrase. The page can't be embedded in another site. The token is collected once, with a one-time code, from the machine that asked; it is limited to list and proxy, read-only by default, pinned to the machine's stable Tailscale ID and blind to owner-only keys. Requests expire after 10 minutes; an approved token not collected in time is revoked. |
| Token rotation | Optional, set per station in spandeck. After a swap, the old token works until the new one is first used (a day at most); a copy of a replaced token is refused with `token_replaced`, so spandeck can tell you someone else used it. An overdue token can only rotate. Changes to the setting are logged. |
| Exposure reports | A reported value is matched against your keys after the reply is sent, and the reply is always the same, so reports can't be used to test guesses. Matches are shown only to you. |
| Duplicates | Detected with a fingerprint keyed by the vault's root key, so the database can't be used to test password guesses, and the web session needs a fresh passphrase before it can submit values to compare. |

Not covered:
- **Root access.** Someone with root on the vault machine while it's unlocked, or at any time if automatic unlock is on.
- **Misuse within a token's scopes.** A `proxy` token that isn't GET-only can do anything the key can do at the provider. It just can't take the key with it.
- **Writing the database file.** Token rows, the owner-only flag and proxy targets aren't signed, so someone who can write `/var/lib/agentvault/data/agentvault.db` (root or the `agentvault` user) can change them. Values stay encrypted.
- **`agentvault-cli run` blanking.** It catches a key, its lines and its common encodings in a program's output, to prevent accidents. A program that sets out to disguise its key can still print it.
- **Names of owner-only secrets.** A token trying to create a secret under a name that an owner-only secret already uses gets "already exists".
- **Clearing the audit log.** It is hash-chained but not keyed, so someone who can write the database file can rewrite it end to end, or drop the newest rows, without detection. To keep a record off the machine, periodically export the head hash shown on the Settings page.

## Limitations

- **One machine.** While the vault's machine is down, apps can't get their keys. A [standby at a second site](#whats-planned) is planned.
- **One owner per vault.** Only one Tailscale login can sign in to the web interface. Other people and programs use tokens.
- **The vault machine runs Linux with systemd, or macOS.** On macOS only the standalone Tailscale app has been tested so far, and downloads are for Apple silicon only (Intel Macs can build from source). Your other devices can be anything on the tailnet.
- **Tailscale only.** It relies on tailscaled for device identity and certificates. Headscale and other control servers are untested.
- **The automatic rotators are tested only against simulated providers.** That covers OpenRouter, Cloudflare, Tailscale, Azure and Google, and the renewal for GitHub Apps, Tailscale OAuth and Slack. The checks that ask a provider what a key can do have been run against many of the real services. Try a rotation on a key you can afford to lose first, and please report what you find.
- **No independent security audit yet.**

## Development

```sh
cargo test                                  # 94 tests: crypto, auth, tokens, CSRF, sealing, MCP, audit chain, import, every rotator against a fake provider
cargo fmt --check && cargo clippy --all-targets -- -D warnings
cargo deny check                            # advisories, licenses, sources
gitleaks dir .                              # no secrets in the tree
agentvault audit-verify -c /etc/agentvault/config.toml  # on the vault machine: is the hash chain intact?
```

CI runs all of these on every push. Pushing a tag such as `v0.1.0` builds the release downloads; see [docs/releasing.md](docs/releasing.md). See [CONTRIBUTING.md](CONTRIBUTING.md) to get involved, [CHANGELOG.md](CHANGELOG.md) for what changed and [ROADMAP.md](ROADMAP.md) for what's next.

## License

[MIT](LICENSE). Contributions are accepted under the same license.
