# Smoke tests

Test native `sshx` against disposable OpenSSH containers: passwords, keys,
encrypted keys, gopass, agents, forwarding, SCP, configuration and failure cases.
The server binds to `127.0.0.1:8022`. Credentials, keyrings, configuration and
sockets are isolated; existing SSH configuration and gopass stores are untouched.

Run commands below from the repository root, as a normal user.

## Linux

Prerequisites: Make, Python 3.9+, Docker with Buildx, gopass, GnuPG and OpenSSH
clients. Building requires the Go version specified in [go.mod](../../go.mod).
GUI checks also need Qarma, Zenity or Matedialog in `/usr/bin:/bin`.

```sh
docker info
make -C tests/smoke build
make -C tests/smoke run
```

If Docker is stopped on a systemd installation, start it first with
`sudo systemctl start docker.service`. Linux dependencies are installed separately;
the bootstrap and Colima targets are macOS-only.

For interactive GUI checks, run from an X11 or Wayland desktop terminal:

```sh
make -C tests/smoke gui
```

Follow the dialogs: select a credential, cancel the next picker, approve signing
and enter the printed test passphrase. Display routing is preserved while test
credentials remain isolated. A Wayland desktop may use XWayland; to check native
Wayland routing explicitly, use `env -u DISPLAY make -C tests/smoke gui`.

## macOS Apple Silicon

### Prepare on the development workstation

With Git, Python 3.9+ and Go available:

```sh
make -C tests/smoke package
```

The bundle in `dist/smoke/` contains:

- `source.tar.gz`: current source, including uncommitted changes and relevant
  untracked files.
- `darwin-arm64.tar.gz`: native `sshx` and `sshx-prompt-zenity` executables.
- `manifest.json` and `checksums.txt`: source hashes, exclusions and checksums.

Git data, build output and common credential/key files are excluded. Review the
manifest before transfer. Packaging does not commit or change the working tree.

Copy these files to `~/sshx-smoke-upload` on the Mac, or build and upload using
an existing SSH alias:

```sh
SMOKE_REMOTE_HOST=my-mac \
  make -C tests/smoke deploy
```

Optional deployment settings: `SMOKE_REMOTE_USER`, `SMOKE_REMOTE_PORT` (default
`22`) and `SMOKE_REMOTE_DIR` (default `sshx-smoke-upload`, home-relative).

### Extract and bootstrap on the Mac

Use Terminal through VNC for initial setup. Homebrew or Apple's Command Line
Tools may require interactive confirmation and administrator privileges.

```sh
cd ~/sshx-smoke-upload
shasum -a 256 -c checksums.txt
sshx_workdir="$(mktemp -d "$HOME/sshx-smoke.XXXXXX")"
cd "$sshx_workdir"
tar -xzf ~/sshx-smoke-upload/source.tar.gz
mkdir -p dist/smoke
tar -xzf ~/sshx-smoke-upload/darwin-arm64.tar.gz -C dist/smoke

make -C tests/smoke bootstrap
eval "$(/opt/homebrew/bin/brew shellenv)"
make -C tests/smoke runtime
make -C tests/smoke run
```

Bootstrap installs Homebrew when absent and only missing packages: Colima, Docker,
Buildx, gopass, GnuPG and Python. It skips installed formulae and does not initialize a personal gopass store.
Each test run creates its own store.

Colima uses the dedicated `sshx-smoke` profile with Apple Virtualization, 2 CPUs,
2 GiB RAM and a 10 GiB data disk. The active Docker context stays unchanged.
**Go is not required on the Mac when using the packaged executables.**

If Apple Virtualization is unavailable, use a separate QEMU profile:

```sh
SMOKE_VM_TYPE=qemu make -C tests/smoke bootstrap
SMOKE_COLIMA_PROFILE=sshx-smoke-qemu SMOKE_VM_TYPE=qemu \
  make -C tests/smoke runtime
SMOKE_COLIMA_PROFILE=sshx-smoke-qemu make -C tests/smoke run
```

If cross-compilation fails, package with `PACKAGE_FLAGS=--source-only`. On the
Mac, skip binary extraction, run `SMOKE_INSTALL_GO=1 make -C tests/smoke bootstrap`,
then `make -C tests/smoke build` to build natively.

## Test commands on either platform

| Command | Purpose |
| --- | --- |
| `make -C tests/smoke run` | Non-GUI suite; works over SSH |
| `make -C tests/smoke gui` | Same suite plus human-operated native dialogs |
| `make -C tests/smoke headless` | Verify that the helper denies without desktop access |
| `make -C tests/smoke check` | Orchestration and available CLI regression checks |
| `make -C tests/smoke clean` | Retry cleanup after an interrupted run |

For `gui`, use a Linux graphical terminal or macOS VNC Terminal. Dialogs have a
30-second deadline. Graphical interaction is manual; no click automation is used.

On Linux, `headless` removes display routing only for the helper process.
On macOS, log out of the graphical account first, then run it through SSH.
Disconnecting VNC alone is not a logout.

## Results and cleanup

Results use **PASS**, **FAIL** and **SKIP**. Failures return a nonzero exit status.
Reports and server logs are saved in `dist/smoke/reports/`. Unsupported agent
certificates and unselected credential backends are explicitly skipped. Scripted
passphrase checks are distinguished from native GUI checks.

Each run attempts to remove its containers, network, image, temporary credentials
and GPG agent. If cleanup fails, restore Docker access and run `make clean`.
Only resources owned by the test run are removed. To stop the dedicated Mac VM:

```sh
make -C tests/smoke runtime-stop
```

## Common settings

| Setting | Purpose |
| --- | --- |
| `SSHX`, `HELPER` | Override the executables in `dist/smoke/bin/` |
| `SMOKE_PORT=8023` | Use another loopback SSH port |
| `SMOKE_DOCKER_CONTEXT=name` | Select a local Unix-socket Docker context |
| `SMOKE_REPORT_DIR`, `SMOKE_SESSION_FILE` | Override report and cleanup-manifest paths |
| `SMOKE_COLIMA_PROFILE` | Select a dedicated `sshx-smoke` or `sshx-smoke-*` profile |
| `SMOKE_CPUS`, `SMOKE_MEMORY`, `SMOKE_DISK` | Override Colima resource defaults |

Use the same custom profile/session settings for cleanup. After changing Go
code, rebuild or transfer the native binaries too; replacing source alone does
not update the executables used by the tests.
