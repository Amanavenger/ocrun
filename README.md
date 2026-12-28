# ocrun

`ocrun` is a macOS and Linux CLI wrapper for a system-installed OpenCode v2 CLI. It isolates OpenCode's configuration, data, state, and cache under `~/.local/share/ocrun/engine/` by setting the `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME` environment variables. Set `OCRUN_HOME` to choose another private state root.

When routing is enabled, `ocrun` sends OpenCode traffic through a local gateway using the selected backend. The backend is selected with `ocrun backend` and routing is enabled or disabled with `ocrun routing on|off`. `ocrun run` owns the gateway and any session-scoped `usque` SOCKS child and cleans them up when the session exits. `ocrun --direct run -- ...` bypasses the gateway for that session. OpenCode's managed service port is persisted under the isolated XDG config and automatically moved to an available loopback port other than the system default `49374`, allowing `ocrun` to coexist with a separately running system OpenCode service.

During a normal running session, a private Unix-domain control socket named `ctl.sock` is created under the `ocrun` state root. CLI commands use it for live status, probes, rotation, and upstream swaps without restarting OpenCode. The socket is removed when the session exits; it is not available outside a running session.

## Platform support

The CLI supports macOS and Linux. The WARP backend and `ocrun repair` are macOS-only because they use Cloudflare WARP's macOS service. Other backends rely on their respective local services or utilities.

## Backends

- **WARP** — route through an existing Cloudflare WARP installation (macOS only).
- **Usque** — start `usque l4-socks` only for the active session; set `OCRUN_USQUE_BIN` to select its executable when it is not on `PATH` or in a standard install location.
- **Proxy Pool** — use a configured HTTP(S) or SOCKS proxy pool.
- **Tor** — use a locally running Tor SOCKS proxy.
- **WireGuard** — validate and use a WireGuard configuration.

OpenCode and optional backend tools (such as `usque`, `warp-cli`, Tor, or WireGuard utilities) are installed separately. `ocrun` does not install or manage system WARP, Tor, or WireGuard services.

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

`ocrun rotate --force` skips the healthy-exit short-circuit, bypasses the rolling hourly rotation cap (still recording the attempt), and requires a different, non-cooling IP bucket. `--force-backend BACKEND` can select a backend explicitly. `WireGuard` does not support in-place rotation.

Before promoting a rotated exit, all rotating backends run a double-trace exit stability check under a shared 15-second budget requiring consecutive traces to resolve to the same IP bucket (IPv4 `/32`, IPv6 `/64`). Mismatches are treated as transient candidate failures without quarantining the IP bucket in the ledger. Probes also classify content-policy and safety-filter rejections as `NonIpRefusal` so they are never misclassified as `QuotaLimited` or `IpBlocked`.

Running `ocrun` without a subcommand starts OpenCode.

## Commands

```text
ocrun run -- <opencode-arguments...>
ocrun [--auto-rotate | --no-auto-rotate] run -- <opencode-arguments...>
ocrun backend <warp|usque|proxy|tor|wireguard>
ocrun routing <on|off>
ocrun auto-rotate <on|off>
ocrun proxy set <proxy-url-or-pool-file>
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

`ocrun proxy set` saves a proxy pool; credentials in configuration are kept private and redacted from status output. For a custom Usque config path, edit the `usqueConfig` value in `egress.json`; the default is `~/.local/share/ocrun/usque-config.json`. The session SOCKS listener binds only to loopback and uses an ephemeral port.

Automatic quota-triggered rotation is opt-in (`autoRotate: false` by default). Persist it with `ocrun auto-rotate on|off` or override it for one session with `--auto-rotate` / `--no-auto-rotate`. When enabled with routing active, `ocrun` watches only its isolated `<OCRUN_HOME>/engine/data/opencode/log/opencode.log` (starting at EOF so historical entries are ignored) for explicit OpenCode v2 `level=ERROR`/`WARN` free-quota errors, coalesces bursts into a single rotation over `ctl.sock`, and skips generic 429s, 502s, `FreeTierError`, and content-policy refusals. After a rotation it discards stale lines written during rotation, applies a 20-second cooldown after success or exponential backoff (`30s`–`600s`) after failure, and sends best-effort macOS notifications via `osascript`. Rotations are capped by a persisted rolling hourly budget (`maxRotationsPerHour`, default `30`), shown as `X/30 in last hour` in `ocrun status`.

Probe requests use the `probeModel` setting in `egress.json`, stored under `OCRUN_HOME` (by default `~/.local/share/ocrun/egress.json`). Use `ocrun probe --model MODEL` for a one-off override or `ocrun probe --set-model MODEL` to persist a new model identifier for probes and rotations. If OpenCode reports that the configured model is missing or retired, `ocrun` discovers the isolated free-model catalog and retries with an enabled free chat model, preferring reasoning- and tool-capable choices. The fallback model is reported to the caller. You can also edit the setting directly:

```json
{
  "probeModel": "provider/model"
}
```

`ocrun models` queries OpenCode v2 with `opencode models --standalone` and filters the returned catalog by provider. The default provider is `opencode`; for `opencode` and `kilo`, free models are shown by default, while other providers show all models by default. Use `--all` to include paid models or `--free` to filter any provider to free models. Free detection recognizes `:free`, `-free`, `/free`, and zero-cost catalog metadata. `--refresh` clears ocrun's isolated model cache before querying. Model IDs with nested slashes are preserved exactly.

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
