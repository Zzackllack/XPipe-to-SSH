# xpipe-to-ssh CLI reference

Full details for the `xpipe-to-ssh` skill. See the repository README for
user-facing documentation.

## Commands and flags

`xpipe-to-ssh [options] [connection] [ssh_args ...]`

Common option groups:

- Discovery: `--list`, `--filter PATTERN` (requires `--list` or `--export`,
  no whitespace; passed to XPipe before fetching details).
- Command generation: `connection`, `--plain`, `--explain`, `--shell
  {auto,posix,powershell,json}`, `--host ADDRESS`, `--pick-host`, `--sftp`,
  `--strict`, `--agent-socket PATH|none`, `--copy`, `--ptb`.
- Execution: `--connect`, `--remote-command COMMAND` (requires `--connect`;
  cannot combine with `--sftp`, `--shell json`, `--plain`, or `--`).
- Export: `--export {ssh-config,yaml,ansible,json}`, `--output PATH`,
  `--force`, `--pick-hosts`.
- Diagnostics: `--no-color`, `--debug`, `--version`, `--help`.

Mutual exclusions include `--list` with `connection` or `--export`;
`--export` with connection-only options; `--host` with `--pick-host`;
`--sftp` with `--remote-command` or arguments after `--`; and `--` requires a
connection before it. Invalid combinations exit `2`; with `--shell json` the
error is JSON (`invalid_arguments`).

## JSON shapes

All payloads have `"schemaVersion": 1`.

- Listing (`--list --shell json`):
  `{"connections": [{"name", "id", "type", "host", "availableHosts", "port"}]}`
- Command (`<connection> --shell json`):
  `{"connection": {"name", "id", "type", "host", "availableHosts", "port", "username", "auth", "gateways"}, "env": {...}, "argv": [...], "warnings": [...]}`
  Adding `--explain` adds `"provenance": [{"argument", "source"}]`.
- Export (`--export json`): `{"schemaVersion": 1, "generator": ..., "hosts": [...]}`.
  `yaml` has the same fields under an ordered `hosts:` list; `ssh-config` is
  an OpenSSH client config; `ansible` is an Ansible inventory with
  `all.hosts`.
- Errors: `{"error": {"code", "message", ...}}` on stdout. Ambiguous selection
  adds `candidates` (`name`, `id`); `strict_warnings` adds `warnings`.

Warnings go to stderr for text output and to the JSON payload for JSON
output. `--explain` text goes to stderr with `--plain`, keeping stdout
command-only.

## Selection behavior

Lookup ranks exact paths, then unique leaf names, then partial matches.
XPipe UUIDs remain the most reliable selector for automation. `--filter`
supports substrings and globs such as `**oracle*`.

`--list` includes SSH (`ssh*`), VNC (`vnc*`), and standalone SFTP (`*sftp*`)
entries. VNC and standalone SFTP entries are discovery-only and fail to render
commands; `--sftp` converts SSH or SSH config hosts into an `sftp` command.
`sshConfigHost` entries resolve through `~/.ssh/config` and cannot use
`--host`/`--pick-host`.

## Agent identity handling

For `passwordManagerAgent` identities, the CLI selects the matching agent and
sets `SSH_AUTH_SOCK` in `env` only when a usable socket is found. Automatic
discovery covers common macOS Bitwarden/1Password sockets, Unix
`SSH_AUTH_SOCK`, and explicit Windows endpoints. Use `--agent-socket PATH` for
a specific socket or `--agent-socket none` to disable binding. Named-pipe or
Pageant environments may need an explicit socket. If target and gateway name
different agents, a warning is emitted because one inherited `SSH_AUTH_SOCK`
may not authenticate both hops; `--strict` rejects that.

## Bulk export details

- Alias is the full XPipe path with whitespace and glob characters folded to
  `-` (for example `default/oracle-oc1`).
- `ssh-config` includes `HostName`, `User`, `Port`, `IdentityFile`,
  `ForwardX11`, gateway `ProxyCommand` entries (with the gateway's `Host` line
  expanded where needed), `IdentityAgent`, and `additionalOptions`.
- `--output PATH` never overwrites an existing file unless `--force` is
  given; `-` writes to stdout. POSIX exports are mode `0600` and published
  atomically. On Windows, inherited directory ACLs apply.
- A broken/unusable connection is skipped with a warning instead of failing
  the whole export; `--strict` turns any warning or skip into exit `2` before
  writing. A request timeout stops the export before publication.
- `--pick-hosts` requires an interactive terminal; menus stay on stderr in
  JSON mode. Empty, out-of-range, or interrupted input aborts with exit `2`
  (or `130` for Ctrl-C) and writes no file.
- No password, passphrase, or decrypted identity payload is written.

## Exit codes and error codes

- `0` success
- `1` XPipe/local integration failure (including unwritable/clobbered output)
- `2` invalid input, selection, or export data
- `130` interactive host menu interrupted with Ctrl-C

Stable JSON error codes include `invalid_arguments`, `invalid_configuration`,
`xpipe_error`, `xpipe_request_failed`, `xpipe_schema_error`,
`selection_failed`, `connection_not_found`, `ambiguous_connection`,
`strict_warnings`, `agent_unavailable`, `clipboard_failed`,
`execution_failed`, `local_process_failed`, `export_output_failed`, and
`internal_error`.

## Configuration and environment

Optional config file: `$XDG_CONFIG_HOME/xpipe-to-ssh/config.toml` (fallback
`~/.config/xpipe-to-ssh/config.toml`). All keys optional:

```toml
shell = "auto"              # auto | posix | powershell | json
agent_socket = "none"       # path, or "none"
ptb = false
api_timeout = 10.0          # seconds, 0 < value <= 300
```

Precedence: CLI flag > environment > config file > default. Set
`XPIPE_TO_SSH_CONFIG` to use another file or `/dev/null` to ignore it. A
malformed config file is an error. Environment variables:
`XPIPE_TO_SSH_SHELL`, `XPIPE_TO_SSH_AGENT_SOCKET`, `XPIPE_API_TIMEOUT`,
`XPIPE_TO_SSH_CONFIG`. `--ptb` or `XPIPE_BEACON_PORT` selects alternate XPipe
builds; the automatic "open XPipe?" prompt is skipped for those and whenever
stdin/stderr is not a TTY or JSON is requested.

## Running without a global install

The skill includes `scripts/xpipe_to_ssh.py`, a PEP 723 script pinned to the
matching PyPI release. With `uv` installed:

```bash
uv run --no-project --script scripts/xpipe_to_ssh.py --list --shell json
```

uv provisions Python 3.13 and `xpipe-to-ssh` in an isolated cached
environment. If `xpipe-to-ssh` is already installed (`uv tool install
xpipe-to-ssh`, `pipx install xpipe-to-ssh`, or a checkout), invoking it
directly avoids the first-run download.

## Troubleshooting

- **XPipe unreachable**: XPipe must be running, unlocked, and HTTP API enabled
  under Settings. Non-interactive runs do not offer to launch it.
- **Authentication rejected**: the HTTP API is disabled or XPipe is locked;
  reopening does not fix an auth failure.
- **Missing dependency**: run `uv sync` in a checkout, or install the CLI from
  PyPI with `uv tool install xpipe-to-ssh`.
- **Launcher cannot resolve the package**: the pinned version may not be on
  PyPI yet (or the machine is offline); check network access or install from
  the repository checkout. Do not edit the pinned version in the launcher.
- **Unexpected failure diagnostics**: add `--debug` for a traceback; use
  `--shell json` for stable machine-readable errors.
- **Clipboard/connect failure**: `--copy` and `--connect` rely on local
  clipboard/ssh executables; `--connect` executes `ssh` replaced into the
  current process with any agent `env` overrides.
