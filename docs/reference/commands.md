# Command reference

## Interactive setup

```text
sshx init [--backend age|gopass|secret-service] [--store PATH] [--identity PATH]
```

[Setup](../getting-started.md#choose-a-credential-backend) requires a controlling
terminal. `--backend` skips the menu. Either path option selects age and takes
a clean absolute path. `--identity` selects a single file in place of any
configured list. For external providers, Enter keeps the current scope.
Use `/` to clear it. Setup leaves agent registrations and Git untouched.
To connect to a credential named `init`, run `sshx ssh init`.

## Password SSH and SCP

```text
sshx [credential] [--ui none|shell|desktop] [sshx options] [remote_command]
sshx ssh [credential] [--ui none|shell|desktop] [sshx options] [remote_command]
sshx scp <credential> [sshx options] <source> <destination>
sshx credentials list [query] [credential options]
```

| Option | Default | Scope |
| --- | --- | --- |
| `--credential-backend auto\|secret-service\|gopass\|age` | `auto` | Password connections and discovery |
| `--secret-collection <label-or-alias>` | Empty | Secret Service password scope |
| `--gopass-prefix <path>` | Empty | Direct gopass scope; selects gopass in auto mode |
| `--verbose[=true\|false]` | `false` | Password connection diagnostics |
| `-x`, `--options <string>` | Empty | OpenSSH options inserted before the target |
| `--ui none\|shell\|desktop` | `none` | SSH and root shorthand credential selection |
| `--prompt-helper <absolute-path>` | Empty | SSH desktop helper setting, independent of agent helper |

[Configuration](../configuration.md) defines YAML defaults, explicit CLI
precedence, empty overrides, parsing and conflict handling. The full `options`
string is replaced by a CLI occurrence; repeated CLI occurrences concatenate.
A credential named after a subcommand can be selected through explicit `ssh`,
for example `sshx ssh agent`.

SSH requires a credential query with `none`; `shell` and `desktop` can browse the selected
scope without one. With a query, one match connects directly and multiple matches
prompt. Without one, the picker prompts even for a single entry. sshx options
must precede the remote command; its remaining tokens are passed through.
Desktop mode requires a controlling terminal and an explicitly configured
version-2 helper when a choice is needed. Cancellation returns 130; invalid or
unavailable UI returns 1 without password retrieval. Successful connections
preserve SSH's exit status. See [selection](../password-authentication.md#choose-a-stored-credential).

## Persistent configuration

```text
sshx config [key [value...]]
sshx config get key [--effective]
sshx config list [--effective]
sshx config set key value...
sshx config unset key
sshx config path
```

With no arguments, `config` lists stored settings; a key reads it, and a key/value
pair stores it. `--effective` adds defaults and provenance to reads. Dotted keys
accept hyphens or underscores. Pass each [age identity](../configuration.md#existing-age-store)
as a separate argument. Lists print as JSON arrays. See
[configuration editing](../configuration.md#inspecting-and-editing-settings) for
validation, comment preservation, and secure publication requirements.

## Age store management

See [Manage an age store](../age.md) for identity generation, initialization,
entry management, checks, policy migration and explicit local trust.
Run `sshx age --help` for the command list.

## Agent registration

For the first connection, follow the [key quick start](../agent/README.md).
[Provider setup](../providers.md) contains the private-key loading commands.

```text
sshx agent register id --backend age|gopass|secret-service --reference exact-reference
  [--collection alias] (--unrestricted-local | --destination user@host ...)
  [--port 22] [--known-hosts file] [--enable] [--confirm] [--replace] [--comment text]
```

Secret Service requires `--collection`. Policy and provider references are explicit;
records default to disabled. Success prints only the fingerprint and enabled state.
Registration reads already trusted pins from one known-hosts file and never fetches
keys or installs remote authorization. Encrypted OpenSSH keys require a no-echo
controlling-terminal prompt; provider unlocking remains separate. Agent lifecycle
flags do not apply. See [registration](../agent/registration.md) for replacement,
validation, and destination-policy behavior.

## Agent lifecycle

| Command | Purpose | Command-specific options |
| --- | --- | --- |
| `agent start --foreground` | Serve until interrupted | `--socket`, `--socket-activation` |
| `agent run -- command [args...]` | Own an agent for one child command | Child arguments after `--` |
| `agent env` | Emit validated shell environment | `--socket`, `--systemd`, `--shell sh\|zsh` |
| `agent status` | Inspect endpoint or managed unit state | `--socket`, `--systemd` |
| `agent stop --systemd` | Stop socket, then service | `--systemd` |
| `agent reset-state` | Clear lock/suppression while stopped | Shared `--state-file` selection |

The following flags configure an agent started by `start` or `run`. They do not
reconfigure another running process. Their defaults may be stored in the separate
`agent` mapping in `config.yaml`; explicit flags override those defaults.

| Flag | Default | Effect |
| --- | --- | --- |
| `--verbose` | `false` | Fixed-category diagnostics on stderr |
| `--prompt-helper <absolute-path>` | None | Local approval and key-passphrase helper |
| `--cache-ttl <duration>` | `0` | Backend signer cache; maximum `5m` |
| `--allow-key-mutations` | `false` | Volatile ssh-add imports, removal and locking |
| `--allow-forwarding` | `false` | Verified destination-constrained forwarding |
| `--state-file <absolute-path>` | XDG state path | Durable lock/suppression domain |

`--state-file` also selects the ledger for offline reset. Flags for `agent run`
belong before `--`; flags after it belong to the child. Linux socket activation
requires `--foreground --socket-activation` and a valid inherited listener.
[Lifecycle](../agent/running.md) documents shutdown and socket ownership.

## Native OpenSSH tools

`SSH_AUTH_SOCK` allows ordinary `ssh`, `scp`, Git and `ssh-add` to reach the agent.
[ssh-add compatibility](../agent/ssh-add.md) lists supported operations and limits.
`ssh-add` imports are separate from [registration](../agent/registration.md).
