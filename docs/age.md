# Manage an age store

Use `sshx age` to manage one encrypted store on Linux or macOS. The commands
use [age.store and age.identity-files](configuration.md#existing-age-store).
An explicit `--store` overrides the path for one command. No store is discovered
from the working directory.

## Personal vault

Run [`sshx init`](getting-started.md#choose-a-credential-backend) and select age.
The wizard uses configured paths when available. The defaults are `$HOME/vault`
and `identity.age` beside [config.yaml](configuration.md#file-location-and-precedence).
New identities require a passphrase. The initial policy has one administrator
and one rule matching every path.

To use specific paths, run

```sh
sshx init --backend age --store "$HOME/vault" --identity "$HOME/.keys/personal.age"
```

For an existing store, supply an identity already granted access. Compare
the displayed store ID and policy digest with the owner before accepting.
A previously accepted, unchanged policy needs no second approval.

If interrupted, rerun with the same paths. Declining trust leaves the identity
and store on disk and keeps the previous configuration. The wizard refuses
unrelated nonempty directories. Use `sshx age init` below for a custom policy.

## Create a store

Choose a new store directory and a separate identity file. Their parents must
exist. Use clean absolute paths without symlinks. The example creates an
administrator identity, prints its public recipient into a shell variable and
builds a policy granting that administrator access to every entry.

```sh
sshx config set age.store "$HOME/vault"
sshx config set age.identity-files "$HOME/vault-identity.age"
recipient=$(sshx age identity generate --output "$HOME/vault-identity.age")
cat > "$HOME/vault-policy.yaml" <<YAML
version: 1
admins: ["$recipient"]
rules:
  - id: default
    path: '^'
    recipients: []
YAML
sshx age init --policy "$HOME/vault-policy.yaml"
sshx age trust
```

Generation prompts twice for a passphrase and refuses to overwrite an existing
file. Keep a secure backup of the identity. For unattended operation,
`--unencrypted` creates a private identity usable by anyone who can read it.

Review the store ID, administrators and ordered rules before typing `yes`.
For an existing store, configure the store and identity paths and start with `sshx age trust`.
Verify the public policy with its owner. Local acceptance records a digest
and does not authenticate the author.

## Manage entries

```sh
sshx age add secret production/alice --target alice@server.example
sshx age add key production/alice-key --file "$HOME/.ssh/id_ed25519"
sshx age list
sshx age check
sshx age remove production/alice
```

Passwords are read without echo. SSH keys pass the same validation as agent
registration. An encrypted SSH key has its own passphrase prompt and retains
its original encryption. Adding a key does not register it with the agent.

Use exact relative logical paths. Add `--replace` to update an existing path.
Removal requires confirmation or `--yes`. Older ciphertext may remain in the
store or Git history.

`list` decrypts accessible catalogs only. `check` also verifies payloads and
reports inaccessible groups and unreferenced objects. A partial check exits
with an error. Use an administrator identity for a complete check. The checks
cannot independently prove every recipient of an age ciphertext.

## Connect using age

```sh
sshx credentials list --credential-backend age
sshx ssh production/alice --credential-backend age
sshx agent register work --backend age --reference production/alice-key \
  --destination alice@server.example --enable
sshx agent run --prompt-helper "$HOME/.local/bin/sshx-prompt-zenity" -- \
  ssh alice@server.example
```

Registration requires an existing host key pin for this destination. See
[registration](agent/registration.md) and [helper installation](agent/confirmation.md#enable-and-run).

Password discovery and the selected payload read each unlock the identity
independently. The CLI prompts on the controlling terminal. A canceled picker
or changed snapshot stops the connection. Agent listing reads only public
registry data. Each authorized signature opens the current store afresh and
checks the snapshot again before releasing the signature.

## Change access

The first matching path expression selects the recipients for an entry.
All administrators are included. Put narrower rules before a catch-all.
After editing the policy file, use a current administrator identity to migrate
the store and review the result.

```sh
sshx age policy apply --file "$HOME/vault-policy.yaml"
sshx age trust --show
sshx age trust
```

A changed policy blocks ordinary access until each user accepts it locally.
Removing a recipient cannot revoke earlier copies. Rotate affected passwords
and replace or revoke SSH keys as needed.

## Share and recover a store

Keep the repository private. Public policies reveal recipients, administrators,
rule names and path patterns. Object sizes, counts and Git history can reveal
activity. Keep sensitive names out of rules and commit messages. Entry paths,
targets and secrets belong inside encrypted objects.

1. Back up the entire store and separately protect encrypted identities and
   their passphrases. Keep a second administrator for recovery. Test a restore
   in a private directory with `sshx age check`. A public recipient alone
   cannot recover a lost identity.
2. Share a consistent snapshot of `manifest.json`, `policies/` and `objects/`.
   Exclude `/manifest.json.lock` and `.agestore-*.tmp`. Keep identity files,
   local trust records and plaintext exports outside Git.
3. On each machine, run `sshx age trust --show`. Compare the store ID and policy
   digest with the administrator over an independent channel before accepting.
   Check the expected Git revision separately. A trusted policy cannot detect
   replay of an older snapshot with the same policy.
4. Serialize updates across clones. For a conflict, pause writers and preserve
   both versions. Restore one verified revision as a unit, check it as an
   administrator, then replay missing changes through the CLI and check again.
   Never combine manifest lines by hand. After a crash or uncertain write,
   inspect the current entries before retrying. Leave unreferenced objects
   in place while readers or other clones may still need them.

If an identity is compromised, remove its recipient from all rules and
administrators, [apply the policy](#change-access) and rotate every exposed
credential at its source. Revoke old authorized keys on the servers and
register the replacements. Old ciphertext may still be readable from backups.

For Go applications, see the [public API example](https://github.com/jfardello/sshx/tree/main/tests/agestore-consumer)
and [acceptance checks](development/testing.md#age-store).

## Automation

Use `--non-interactive` to forbid prompts. For automated policy acceptance,
pass a previously verified digest to `sshx age trust --accept DIGEST`.
Both add commands accept `--stdin` from a file or pipe. This disables prompts,
so the age identity and any imported SSH key must be usable without unlocking.
Use `--file` for interactive encrypted SSH key import. The payload limit is
64 KiB. Password input accepts one trailing LF or CRLF and rejects embedded
line breaks and NUL bytes.
