---
name: xpipe-to-ssh
description: Use XPipe-managed SSH and SFTP connections from the terminal or AI agent workflows. Lists XPipe hosts, resolves a connection by name, path, or UUID, and generates password-free OpenSSH, sftp, ssh-config, Ansible, YAML, or JSON output through the xpipe-to-ssh CLI. Use when the user mentions XPipe, wants to find or connect to a saved SSH host, run a command over an XPipe connection, or export XPipe connections.
license: AGPL-3.0-only
compatibility: Requires uv (or an installed xpipe-to-ssh CLI), network access to PyPI on first run, and a running, unlocked XPipe desktop app with its local HTTP API enabled.
---

# XPipe to SSH

Convert connections saved in XPipe into standalone OpenSSH/SFTP commands, or
export all saved connections as config. Passwords stored in XPipe are never
placed in argv, JSON, environment variables, or logs.

## Running the tool

Paths in this skill are relative to the directory containing this `SKILL.md`;
use absolute paths when your working directory is elsewhere.

1. If `command -v xpipe-to-ssh` succeeds, use `xpipe-to-ssh` directly.
2. Otherwise use the bundled launcher, which fetches the pinned release from
   PyPI into uv's cache on first use:

   ```bash
   uv run --no-project --script scripts/xpipe_to_ssh.py --help
   ```

   Replace `xpipe-to-ssh` in every example below with
   `uv run --no-project --script /absolute/path/to/scripts/xpipe_to_ssh.py`.
   The launcher works on Windows too (no executable bit or shebang needed).
3. If `uv` is unavailable, check for `uvx`, `pipx`, or `xpipe-to-ssh` in
   another location. If the tool is not installed at all, ask the user before
   installing it: `uv tool install xpipe-to-ssh` or
   `pipx install xpipe-to-ssh` (Python 3.13+ is required; uv can fetch Python).

XPipe must be running, unlocked, and have **Settings → HTTP API** enabled.
Non-interactive runs never prompt to launch XPipe. If the daemon is
unreachable, ask the user to start and unlock XPipe; do not probe its internal
files or authentication token.

## Workflow

### 1. Discover connections

List SSH, SSH config, VNC, and standalone SFTP entries as JSON:

```bash
xpipe-to-ssh --list --shell json
```

Narrow at the daemon with a name substring or glob (no whitespace):

```bash
xpipe-to-ssh --list --filter prod --shell json
xpipe-to-ssh --list --filter '**oracle*' --shell json
```

Each connection has `name`, stable XPipe `id`, `type`, `host`,
`availableHosts`, and `port`. `port: null` means the OpenSSH default or that an
SSH config host owns its own port. VNC and standalone SFTP entries are
discovery-only: `--list` shows them, but selecting VNC fails with a clear
error.

Select by UUID when scripting; names, full paths, unique leaf names, and
partial matches also work. If a selector is ambiguous, the JSON error has
`code: "ambiguous_connection"` and a `candidates` array — choose a candidate's
`id` or ask the user.

### 2. Generate an SSH command

For agent use, prefer structured output:

```bash
xpipe-to-ssh <selector> --shell json
```

Parse `argv` and `env` from the result. Run `argv` as an argument vector, not
by re-splitting a shell string, and merge `env` into the child environment.
Do not drop `warnings` — surface them to the user. Add `--explain` when the
user wants to audit where each argument came from.

For a human-readable command:

```bash
xpipe-to-ssh <selector> --plain
xpipe-to-ssh <selector> --plain --explain
```

`--explain` maps every argument to its XPipe source; with `--plain` the
explanation goes to stderr so stdout stays command-only.

If a connection has several available addresses, the CLI uses XPipe's selected
host unless the user chooses otherwise. Show `availableHosts` and ask before
overriding with `--host ADDRESS`. `--pick-host` is interactive and fails
without a TTY.

Pass extra ssh options before the destination with `--`; they are not
validated against the ssh grammar and produce a warning:

```bash
xpipe-to-ssh <selector> --plain -- -o BatchMode=yes -J jump.example
```

### 3. Run a remote command (only when asked)

`--connect` replaces the CLI process with local `ssh`. Only use it when the
user explicitly asks to connect or run the command:

```bash
xpipe-to-ssh <selector> --connect --remote-command 'uname -a'
```

The command string is passed to the remote shell as one OpenSSH argument, so
shell operators and expansions run remotely; it cannot contain control
characters and cannot be combined with `--`, `--sftp`, `--plain`, or
`--shell json`. It may prompt for a password if key authentication fails, so
avoid it in unattended automation unless authentication is known to work.

For unattended custom ssh flags plus a remote command, request `--shell json`
with extra args (for example `-- -o BatchMode=yes`), then build `argv` plus the
remote command yourself.

### 4. Generate an SFTP command

```bash
xpipe-to-ssh <selector> --sftp --plain
```

`--sftp` uses capital `-P` for ports, folds the username into `user@host`,
omits `-X`, and preserves gateway and agent handling. It cannot be combined
with `--remote-command` or arguments after `--`. For scripted transfers, add
`-b -` so sftp reads `get`/`put`/`ls` commands from stdin.

### 5. Bulk export

Export every matching connection; `--filter` narrows at the daemon:

```bash
xpipe-to-ssh --export ssh-config --output ~/.ssh/config.d/xpipe.conf
xpipe-to-ssh --export yaml --output hosts.yaml
xpipe-to-ssh --export ansible --output inventory.yml
xpipe-to-ssh --export json --filter '**prod**'
```

Formats: `ssh-config`, `yaml`, `ansible`, `json`. Output goes to stdout by
default; `--output PATH` publishes atomically and refuses to overwrite an
existing file unless `--force` is passed. Never pass `--force` or edit the
user's `~/.ssh/config` without explicit confirmation. `--pick-hosts` is
interactive only. Gateway/agent details and warnings are documented in the
reference.

## Safety and output contract

- Never export, print, or ask for XPipe-managed passwords. The CLI deliberately
  omits them; SSH may prompt for a password if key authentication fails.
- Treat hostnames, usernames, identity paths, and generated commands as
  sensitive. Show the user what will run before executing a connection unless
  they already asked for that exact action.
- Do not copy secrets into shell history, logs, or chat. Use `--shell json`
  for machine parsing; do not parse pretty tables or `--help` text.
- `--list --plain` is tab-separated discovery data; `--plain` on a connection
  prints only the command. Prefer JSON whenever structure matters.
- Use `--strict` when a warning should fail the operation (exit code `2`,
  JSON code `strict_warnings`).
- Exit codes: `0` success; `1` XPipe/local integration failure; `2` invalid
  input, selection, or export data; `130` interactive menu interrupted.
  JSON failures are printed on stdout as
  `{"schemaVersion": 1, "error": {"code": ..., "message": ...}}` (plus
  `candidates` or `warnings` when relevant).
- For `passwordManagerAgent` identities, agent sockets are auto-discovered
  where supported. Use `--agent-socket PATH` for an explicit socket, or
  `--agent-socket none` to disable binding. Use `--ptb` for an XPipe PTB build.

See [the CLI reference](references/cli-reference.md) for flags, JSON shapes,
error codes, configuration, and export details.
