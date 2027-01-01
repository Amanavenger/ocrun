# ocrun

`ocrun` is a macOS and Linux CLI wrapper for a system-installed OpenCode v2 CLI. It isolates OpenCode's configuration, data, state, and cache under `~/.local/share/ocrun/engine/` by setting the `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME` environment variables. Set `OCRUN_HOME` to choose another private state root. Relative paths resolve once against the directory where you start `ocrun`.

When routing is enabled, `ocrun` sends OpenCode traffic through a local gateway using the selected backend. The backend is selected with `ocrun backend` and routing is enabled or disabled with `ocrun routing on|off`. `ocrun run` owns the gateway and any session-scoped managed tunnel child (`usque`, `ssh`, or `wireproxy`), retiring replaced live tunnels through a grace-period reaper (up to 30 seconds, or early once old-generation connections reach `0` after a 2-second minimum) and killing/reaping all active and retired children on exit. `ocrun --direct run -- ...` bypasses the gateway for that session. OpenCode's managed service port is persisted under the isolated XDG config and automatically moved to an available loopback port other than the system default `49374`, allowing `ocrun` to coexist with a separately running system OpenCode service.

With routing enabled, the default `ocrun routing scope opencode` sends `opencode.ai`, its subdomains, and Cloudflare trace hosts through the backend. Other destinations connect directly. Use `ocrun routing scope all` to route all gateway traffic through the backend. Explicit bypass rules take precedence in both scopes.

At startup, `usque`, `ssh`, and `wireproxy` must pass a Cloudflare connectivity check through the tunnel (up to four seconds). If startup fails, `ocrun` tries configured failover targets in order. It uses a direct connection only if `direct` is listed; otherwise it stops when no target works.

During a normal running session, a private Unix-domain control socket named `ctl.sock` is created under the `ocrun` state root. CLI commands use it for live status, probes, rotation, and upstream swaps without restarting OpenCode. The socket is removed when the session exits; it is not available outside a running session.

## Platform support

The CLI supports macOS and Linux. The WARP backend and `ocrun repair` are macOS-only because they use Cloudflare WARP's macOS service. Other backends rely on their respective local services or utilities.

## Installation (macOS & Linux)

> **Windows:** Native Windows is not supported (`ocrun` relies on Unix domain sockets, POSIX file locks, and Unix signals). Run `ocrun` inside **WSL2** using the Linux steps below.

### 1. Install OpenCode v2 CLI

Pick one method:

```sh
# macOS (Homebrew)
brew install anomalyco/tap/opencode-v2

# macOS / Linux (official script)
curl -fsSL https://opencode.ai/v2/install | bash

# Cross-platform (npm)
npm install -g @opencode/cli
```

Verify with `opencode --version`.

### 2. Install `ocrun`

Download the prebuilt macOS (`arm64` / `x86_64`) or Linux binary from [GitHub Releases](https://github.com/Amanavenger/ocrun/releases) and place it on your `PATH` (for example `~/.local/bin/ocrun`), or build from source with Cargo:

```sh
cargo install --git https://github.com/Amanavenger/ocrun ocrun-cli
ocrun --version
```

### 3. Install a routing backend (optional)

`ocrun` works immediately in direct mode (`ocrun --direct`). To route OpenCode traffic (`opencode.ai`) through an isolated tunnel while keeping OpenAI, ChatGPT, and MCP servers direct:

* **Usque (recommended, rootless Cloudflare WARP):** Download the matching Darwin/Linux archive from [Diniboy1123/usque Releases](https://github.com/Diniboy1123/usque/releases), verify against `checksums.txt`, and put `usque` on your `PATH`. Then select it with `ocrun backend usque`.
* **Wireproxy (rootless WireGuard):** Install via `go install github.com/windtf/wireproxy/cmd/wireproxy@latest` or [windtf/wireproxy Releases](https://github.com/windtf/wireproxy/releases), import a WireGuard `.conf` with `ocrun wireproxy add <file.conf>`, and run `ocrun backend wireproxy`.
* **SSH / Proxy / Tor:** Configure directly with `ocrun ssh set`, `ocrun proxy set`, or `ocrun backend tor`.

## Backends

- **WARP** — route through an existing Cloudflare WARP installation (macOS only).
- **Usque** — start `usque l4-socks` only for the active session; set `OCRUN_USQUE_BIN` to select its executable when it is not on `PATH` or in a standard install location.
- **SSH** — spawn system OpenSSH directly (argv-only, no shell) as a loopback `ssh -D` SOCKS5 tunnel (`-N`, `-D 127.0.0.1:<port>`, `-o BatchMode=yes`, `-o ExitOnForwardFailure=yes`, `-o ServerAliveInterval=15`, `-o ServerAliveCountMax=3`, `-o ConnectTimeout=10`, optional `-p <port>`, `-- <destination>`). Set `OCRUN_SSH_BIN` to override `ssh` lookup (`PATH`, then `/usr/bin/ssh`).
- **Wireproxy** — run standard full-tunnel WireGuard `.conf` files rootlessly in userspace over loopback SOCKS5 (no `sudo` or system TUN interface; tested with `windtf/wireproxy` v1.1.3). Set `OCRUN_WIREPROXY_BIN` to override lookup (`PATH`, `~/.local/bin/wireproxy`, `/usr/local/bin/wireproxy`).
- **Proxy Pool** — use a configured HTTP(S) or SOCKS proxy pool.
- **Tor** — use a locally running Tor SOCKS proxy.
- **WireGuard** — validate and use a system full-tunnel WireGuard configuration via `sudo wg-quick` (use **Wireproxy** above for rootless userspace `.conf` routing).

OpenCode and optional backend tools (such as `usque`, `ssh`, `wireproxy`, `warp-cli`, Tor, or WireGuard utilities) are installed separately. `ocrun` does not install or manage system WARP, Tor, or WireGuard services.

## Install

Install Rust using [rustup](https://rustup.rs/), then install the CLI from a checkout:

```sh
cargo install --path crates/ocrun-cli
```

Ensure the Cargo bin directory is on `PATH`, and ensure the OpenCode v2 CLI is available as `opencode` or `opencode-cli`. `OCRUN_OPENCODE_BIN` can point to a specific executable.

## Quick start

```sh
# Select a backend and enable routing
ocrun backend usque
ocrun routing on

# Run OpenCode (arguments after -- are passed through)
ocrun run -- --help

# Inspect current route and probe the configured route
ocrun status
ocrun probe

# Rotate the configured backend
ocrun rotate
```

Rotation shares one 60-second transport deadline across registration, verification, retries, and failover.

`ocrun rotate --force` skips the healthy-exit short-circuit, bypasses the rolling hourly rotation cap (still recording the attempt), and requires a different, non-cooling IP bucket. `--force-backend BACKEND` can select a backend explicitly. `WireGuard`, single-host `ssh`, and single-profile `wireproxy` do not support in-place rotation (configure additional hosts/profiles or a failover chain).

Before promoting a rotated exit, all rotating backends run a double-trace exit stability check under a shared 15-second budget requiring consecutive traces to resolve to the same IP bucket (IPv4 `/32`, IPv6 `/64`). Mismatches are treated as transient candidate failures without quarantining the IP bucket in the ledger. Probes also classify content-policy and safety-filter rejections as `NonIpRefusal` so they are never misclassified as `QuotaLimited` or `IpBlocked`.

Running `ocrun` without a subcommand starts OpenCode.

## Commands

```text
ocrun [--direct] [--auto-rotate | --no-auto-rotate] run -- <opencode-arguments...>
ocrun backend <warp|usque|proxy|tor|wireguard|wireproxy|ssh>
ocrun routing <on|off>
ocrun routing scope <opencode|all>
ocrun auto-rotate <on|off>
ocrun proxy set <proxy-url-or-pool-file>
ocrun ssh set <hosts...>
ocrun ssh clear|show
ocrun wireproxy add <conf-paths...>
ocrun wireproxy remove <name>
ocrun wireproxy clear|show
ocrun wireproxy single-session <on|off>
ocrun failover set <comma-separated-targets>
ocrun failover off|show
ocrun bypass add <pattern>
ocrun bypass remove <pattern>
ocrun bypass clear
ocrun bypass show
ocrun profile <on|off|clear|show>
ocrun profile add <file.md> [model-prefix]
ocrun profile set <model-prefix> <path-to-md>
ocrun profile unset <model-prefix>
ocrun profile repo set <owner/repo-or-github-url> [--ref <ref>] [--manifest <path>]
ocrun profile repo pin <model-prefix> <repo-rel-path>
ocrun profile repo unpin <model-prefix>
ocrun profile repo show|clear
ocrun profile sync
ocrun tor [--port PORT] [--control-port PORT] [--password PASSWORD]
ocrun wg <wireguard-config>
ocrun status [--json]
ocrun probe [--model MODEL | --set-model MODEL]
ocrun models [--provider PROVIDER] [--all | --free] [--refresh] [--json]
ocrun models [--provider PROVIDER] keep|hide|show <MODEL_ID...>
ocrun models [--provider PROVIDER] tag <MODEL_ID> <LABEL>
ocrun models [--provider PROVIDER] reset
ocrun models hide-provider|show-provider <PROVIDER>
ocrun bench [--models <ID,...> | --all-free] [--timeout SECS] [--verbose] [--json]
ocrun rotate [--force] [--force-backend BACKEND]
ocrun ledger [clear]
ocrun repair
ocrun init-command
ocrun purge [--include-global]
```

`ocrun proxy set` saves a proxy pool; credentials in configuration are kept private and redacted from status output. Repeated transport failures increase a candidate's cooldown from one to ten minutes. A successful check or 30 minutes without a failure resets the count. For a custom Usque config path, edit the `usqueConfig` value in `egress.json`; the default is `<OCRUN_HOME>/usque-config.json`. All session-managed SOCKS listeners (`usque`, `ssh`, and `wireproxy`) bind only to loopback and use ephemeral ports.

`ocrun ssh set vps1 user@example.com:2222` validates targets strictly (rejecting leading `-`, whitespace, control characters, and shell metacharacters), deduplicates while preserving order, resets `sshActive` to the first host, and resets `sshPort` to `0` without changing `backend` in `egress.json` (switch explicitly with `ocrun backend ssh`). Usernames are redacted as `***@host[:port]` in status and error output. With multiple hosts, `ocrun rotate` moves across non-cooling targets verified by double-trace and 2-of-3 probe.

`ocrun wireproxy add vpn-location.conf` validates full-tunnel `.conf` files (`[Interface]`, `[Peer]`, and `0.0.0.0/0` in `AllowedIPs`) and stores copies under `<OCRUN_HOME>/wireproxy/` (`0700` directory, `0600` files). Profile names allow ASCII letters, digits, `.`, `_`, and `-` (no leading `-`, leading/trailing `.`, `..`, path separators, whitespace, or control chars; max 48 chars), and duplicate or existing names are rejected. `wireproxy add` does not change `backend` and keeps an existing `wireproxyActive` profile and `wireproxyPort` intact. Runtime wrapper INIs are created inside non-predictable `0700` temp directories (`create_new(true)`, `0600` file on Unix), invoked as `wireproxy -s -c <wrapper>` with `Stdio::null()`, and removed when the process drops. `PrivateKey`, `PresharedKey`, and raw `.conf` contents are never printed — status and CLI output show only the profile name and `[Peer]` `Endpoint` host:port. Set `wireproxySingleSession` (`false` by default) via `ocrun wireproxy single-session on|off`; when `on`, active and retired `wireproxy` tunnels are stopped before launching a replacement for 1-device VPN tiers, without affecting non-`wireproxy` tunnels.

Cross-backend failover is opt-in (`failoverOrder: []` by default in `egress.json`, preserving single-backend behavior). Configure an ordered list with `ocrun failover set usque,wireproxy,ssh,direct`, clear it with `ocrun failover off`, or inspect it with `ocrun failover show`. Valid targets are `warp`, `tor`, `proxy`, `wireguard`, `wireproxy`, `usque`, `ssh`, and `direct`. When rotation exhausts the active backend, `ocrun` walks `failoverOrder` in order, skipping already-exhausted, unconfigured, cooling (`warp`/`usque` cooldown files), and full-tunnel `wireguard` targets, and stops immediately on `NonIpRefusal`. Each candidate is verified directly (double-trace + 2-of-3 probe, or direct usage probe for `direct`) before hot-swapping the live gateway without overwriting the primary `backend` or `routing` in `egress.json`.

Domain-scoped direct bypass routes exact hostnames (such as `api.example.com`) and subdomain suffixes (`.example.com`, or `*.example.com` normalized to `.example.com`, matching the apex and subdomains without matching lookalikes like `evil-example.com`) directly instead of through the active upstream backend. Rules are validated, deduplicated, sorted, and persisted in `egress.json` under `directBypass` (empty by default). Changes hot-apply over `ctl.sock` without dropping active connections (if the live control socket is busy, such as mid-rotation, the change is saved to `egress.json` for a later retry or restart). Bypassed connections dial directly without mutating tunnel health or triggering failover/rotation, and the active list is reported in `ocrun status` and `ocrun status --json` (`directBypass`).

`ocrun status` checks managed child liveness locally with `try_wait()` (`usqueAlive`, `sshAlive`, `wireproxyAlive` in JSON and an exited notice in text when a live backend child has stopped), displays `activeFailover` in JSON and `backend: <primary> (active failover: <target>)` in text during failover, reports `colo=` plus best-effort IPv4/IPv6 traces, shows `profilesEnabled`, `profilesMapped`, and `profilesRemote` (`{ repo, cached }` or `null`) in JSON (`profiles: on|off (N mapped)` plus `, remote: owner/repo@ref, N cached` in text when configured), and shows `Cloudflare trace: unavailable` instead of falling back to a direct trace when `routing` is on and the offline tunnel or gateway cannot start.

`ocrun profile add Guide.md` maps `guide` to `Guide.md`. Use `ocrun profile add Guide.md provider/model` to override the inferred prefix. In a session, use `/ocprofile add [model-prefix] <file.md>` or `/ocprofile remove <model-prefix>` (`set` and `unset` also work). Paths can be project-relative or start with `~/`; quote paths containing spaces.

**Ctrl+P → Manage ocrun profiles** lets you choose the current model, a known prefix, or a custom prefix. Import a file, reuse a local profile, pin an indexed remote file, or remove a mapping or pin. The manager works offline. Local mappings take precedence over pins. Use **Toggle ocrun profiles** to enable injection.

`ocrun profile` manages opt-in per-model instruction profiles under `<OCRUN_HOME>/profiles/` (`0700` directory, `0600` atomic `state.json` and `<name>.md` files, disabled by default with `enabled: false`, no network fetches unless a remote GitHub repo is configured). `ocrun profile set <model-prefix> coding.md` validates the `.md` file (UTF-8, non-empty/non-whitespace-only, max 64 KiB; names allow ASCII letters, digits, `.`, `_`, and `-` up to 48 chars with no leading `-`, leading/trailing `.`, `..`, path separators, whitespace, or control chars; prefixes are lowercased with no leading `-`, whitespace, or control chars), and `ocrun profile unset` or replacing a prefix with a different profile automatically removes unreferenced `.md` files. Matching is dual-tier longest-prefix-wins: provider-qualified prefixes containing `/` match `<provider>/<model>` and take precedence over bare prefixes matching `<model>`. `ocrun profile show` prints only `enabled: on|off`, `prefix -> name (N bytes)`, and remote repo/cache summary (when configured), never raw file bodies. `ocrun profile clear` removes both manual `.md` files and `<OCRUN_HOME>/profiles/remote/`.

An optional user-configured GitHub repository (`owner/repo` or `https://github.com/owner/repo`, default `--ref main` and `--manifest manifest.json`) can be attached with `ocrun profile repo set` and inspected or cleared with `ocrun profile repo show|clear` (`clear` removes `<OCRUN_HOME>/profiles/remote/` without touching manual local `.md` files). Use `ocrun profile repo pin <model-prefix> <repo-rel-path>` / `unpin <model-prefix>` to pin a prefix to a specific remote `.md` file; pins survive index refreshes and orphan pruning and keep updating via `ETag`. Precedence is: manual local `mappings` > remote `pins` > remote auto-discovered `mappings`. Remote files are cached separately under `<OCRUN_HOME>/profiles/remote/` (`0700` dir, `0600` atomic SHA-256-stemmed `.md` files). Requests are strictly restricted to `https://api.github.com` and `https://raw.githubusercontent.com` (with post-redirect origin validation in `index.ts`), use conditional `If-None-Match` (`ETag`) caching, and enforce bounded 64 KiB UTF-8 reads (streaming with `content-length` and reader byte caps in `index.ts`, capped reads in `ocrun profile sync`). Index resolution fetches `<manifest>` first and automatically falls back to the Git Trees API on `404` (excluding `README.md`, `AGENTS.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `LICENSE.md`, and hidden path segments; using normalized stem + compact alphanumeric matching without trailing date suffixes). Existing cached files are preserved on `304` or network errors; after a successful index refresh, orphaned remote `.md` files no longer referenced by `remote.mappings`, `remote.pins`, or `remote.files` are pruned.

In OpenCode, `/ocprofile repo set <repo> [--ref <ref>] [--manifest <path>]` accepts the same flags as the CLI. The positional form `/ocprofile repo set <repo> [ref] [manifest]` also works.

Multiple prefixes can share a local filename when the contents match. If another prefix uses that filename for different instructions, rename the source file before importing it. Profile edits wait up to about 250 ms for `.state.lock` and can reclaim an empty lock directory older than 15 seconds.

On `ocrun run`, `OCRUN_PROFILES_DIR` is passed alongside `XDG_*` and the managed OpenCode v2 plugins are synced write-only-on-change into `<OCRUN_HOME>/engine/config/opencode/plugins/ocrun-profiles/` (`index.ts`, `tui.tsx`, and their shared `state.ts`, leaving `~/.config/opencode/` untouched; both plugins fall back to `../../../../../profiles` if the env var is unset). `index.ts` hooks `context` (strict zero-network no-op when disabled), injects cached remote profiles immediately with independent 10-minute background refresh intervals for each file and the index (60-second index error backoff), uses a four-second fetch budget for uncached models (retrying once without `If-None-Match` if a `304` has no usable cache), records missing local+remote models once per `(session, model)` in `<OCRUN_HOME>/profiles/.last-notice.json` (never triggering an extra LLM turn via `ctx.session.synthetic`), and adds `/ocprofile [on|off|toggle|sync|status|repo set|pin|unpin|show|clear]` with in-memory hook diagnostics (`/ocprofile sync` bypasses error backoff; `lastOutcome` reports `missing: no profile for ...`). `tui.tsx` stays pure UI with zero network calls: a `Profiles: ON` / `Profiles: OFF` status badge in `prompt.footer.status`, a `Ctrl+P` palette entry (`Toggle ocrun profiles`) that atomically flips `enabled` while preserving `mappings` and `remote`, and a 1-second poll displaying `.last-notice.json` once as a warning toast.

Automatic quota-triggered rotation is opt-in (`autoRotate: false` by default). Persist it with `ocrun auto-rotate on|off` or override it for one session with `--auto-rotate` / `--no-auto-rotate`. When enabled with routing active, `ocrun` watches only its isolated `<OCRUN_HOME>/engine/data/opencode/log/opencode.log` (starting at EOF so historical entries are ignored) for explicit OpenCode v2 `level=ERROR`/`WARN` free-quota errors, coalesces bursts into a single rotation over `ctl.sock`, and skips generic 429s, 502s, `FreeTierError`, and content-policy refusals. After a rotation it discards stale lines written during rotation, applies a 20-second cooldown after success or exponential backoff (`30s`–`600s`) after failure, and sends best-effort macOS notifications via `osascript`. On watcher startup, persisted cooldown state in `auto-rotate.json` is restored (active cooldowns clamped to `600s`; failure counts preserved across active cooldowns or restarts within `600s` of expiry, and reset to `0` once stale or when no cooldown timestamp is present). Rotations are capped by a persisted rolling hourly budget (`maxRotationsPerHour`, default `30`), shown as `X/30 in last hour` in `ocrun status`.

Probe requests use the `probeModel` setting in `egress.json`, stored under `OCRUN_HOME` (by default `~/.local/share/ocrun/egress.json`). Use `ocrun probe --model MODEL` for a one-off override or `ocrun probe --set-model MODEL` to persist a new model identifier for probes and rotations. If OpenCode reports that the configured model is missing or retired, `ocrun` discovers the isolated free-model catalog and retries with an enabled free chat model, preferring reasoning- and tool-capable choices. The fallback model is reported to the caller. You can also edit the setting directly:

```json
{
  "probeModel": "provider/model"
}
```

`ocrun models` queries OpenCode v2 with `opencode models --standalone` and filters the returned catalog by provider. It defaults to `--provider opencode` (use `--provider <name>` for custom providers); for `opencode` and `kilo`, free models are shown by default, while other providers show all models by default. Use `--all` to include paid models or `--free` to filter any provider to free models. Free detection recognizes `:free`, `-free`, `/free`, and zero-cost catalog metadata. `--refresh` clears ocrun's isolated model cache before querying. Model IDs with nested slashes are preserved exactly.

The `keep`, `hide`, `show`, `tag`, and `reset` actions manage model visibility and display names only under the selected provider in the isolated OpenCode config; `keep` applies against that provider's full catalog and rejects unknown IDs. `hide-provider` and `show-provider` add or remove the matching provider-use deny policy. These edits preserve unrelated settings and other providers.

`ocrun bench` runs three deterministic coding/aliasing, exact-schema JSON, and circular-queue checks against one or more models. Use `--models ID,...` to choose models or `--all-free` to benchmark every enabled free catalog model; without either, it tries the configured free probe model. Results include per-model score, per-check pass/fail, latency, and quota/network status. `--verbose` shows extracted response snippets, `--json` emits structured check results, and `--timeout` sets the timeout in seconds per prompt.

`ocrun purge` removes the isolated OpenCode free identity after saving a backup. `--include-global` explicitly opts into the legacy global OpenCode data directory; otherwise global OpenCode state is left untouched.

Tagged `v*.*.*` releases are verified on macOS and Linux before packaging, then published for Apple Silicon macOS and x86_64 Linux with `SHA256SUMS.txt`. Download the archive from the [GitHub Releases](https://github.com/Amanavenger/ocrun/releases) page. On Apple Silicon macOS, if replacing an existing local binary fails with a Mach-O signature `Killed: 9`, remove it before installing the new build:

```sh
rm -f ~/.cargo/bin/ocrun && install -m 755 target/release/ocrun ~/.cargo/bin/ocrun
```

The opt-in live OpenCode CLI contract tests use temporary isolated profiles and can be run with `cargo test -p ocrun-cli -- --ignored`; they require the real `opencode` executable to be installed.

## License and attribution

This project is MIT-licensed; see [`LICENSE`](LICENSE). Portions of `crates/net-trust` and `crates/ocrun-egress` are adapted from [anomalyco/opencode-rune](https://github.com/anomalyco/opencode-rune) and [DiyonGamage/Wazi-Code](https://github.com/DiyonGamage/Wazi-Code); see [`NOTICE`](NOTICE) for attribution.
