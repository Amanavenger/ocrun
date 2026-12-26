# ocrun

`ocrun` is a macOS and Linux CLI wrapper for a system-installed OpenCode v2 CLI. It isolates OpenCode's configuration, data, state, and cache under `~/.local/share/ocrun/engine/` by setting the `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, and `XDG_CACHE_HOME` environment variables. Set `OCRUN_HOME` to choose another private state root.

When routing is enabled, `ocrun` sends OpenCode traffic through a local gateway using the selected backend. The backend is selected with `ocrun backend` and routing is enabled or disabled with `ocrun routing on|off`. `ocrun run` owns the gateway and any session-scoped `usque` SOCKS child and cleans them up when the session exits. `ocrun --direct run -- ...` bypasses the gateway for that session.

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

`ocrun rotate --force` skips the healthy-exit short-circuit and requires a different, non-cooling IP bucket. `--force-backend BACKEND` can select a backend explicitly. `WireGuard` does not support in-place rotation.

Running `ocrun` without a subcommand starts OpenCode.

## Commands

```text
ocrun run -- <opencode-arguments...>
ocrun backend <warp|usque|proxy|tor|wireguard>
ocrun routing <on|off>
ocrun proxy set <proxy-url-or-pool-file>
ocrun tor [--port PORT] [--control-port PORT] [--password PASSWORD]
ocrun wg <wireguard-config>
ocrun status [--json]
ocrun probe [--model MODEL | --set-model MODEL]
ocrun rotate [--force] [--force-backend BACKEND]
ocrun ledger [clear]
ocrun repair
ocrun init-command
ocrun purge [--include-global]
```

`ocrun proxy set` saves a proxy pool; credentials in configuration are kept private and redacted from status output. For a custom Usque config path, edit the `usqueConfig` value in `egress.json`; the default is `~/.local/share/ocrun/usque-config.json`. The session SOCKS listener binds only to loopback and uses an ephemeral port.

Probe requests use the `probeModel` setting in `egress.json`, stored under `OCRUN_HOME` (by default `~/.local/share/ocrun/egress.json`). Use `ocrun probe --model MODEL` for a one-off override or `ocrun probe --set-model MODEL` to persist a new model identifier for probes and rotations. You can also edit the setting directly:

```json
{
  "probeModel": "provider/model"
}
```

`ocrun purge` removes the isolated OpenCode free identity after saving a backup. `--include-global` explicitly opts into the legacy global OpenCode data directory; otherwise global OpenCode state is left untouched.

## License and attribution

This project is MIT-licensed; see [`LICENSE`](LICENSE). Portions of `crates/net-trust` and `crates/ocrun-egress` are adapted from [anomalyco/opencode-rune](https://github.com/anomalyco/opencode-rune) and [DiyonGamage/Wazi-Code](https://github.com/DiyonGamage/Wazi-Code); see [`NOTICE`](NOTICE) for attribution.
