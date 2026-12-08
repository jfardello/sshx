#!/bin/bash
set -euo pipefail
[[ $(uname -s) == Darwin ]] || { echo 'bootstrap is macOS-only' >&2; exit 1; }
[[ $(uname -m) == arm64 ]] || { echo 'run from a native Apple Silicon shell (not Rosetta)' >&2; exit 1; }
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_UPGRADE=1
if [[ ! -x /opt/homebrew/bin/brew ]]; then
    echo 'Installing Homebrew using its official interactive installer (administrator approval may be required).'
    installer=$(mktemp /private/tmp/sshx-brew.XXXXXX)
    trap 'rm -f "$installer"' EXIT
    curl --fail --location --proto '=https' --tlsv1.2 \
      https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh -o "$installer"
    /bin/bash "$installer"
fi
eval "$(/opt/homebrew/bin/brew shellenv)"
packages=(colima docker docker-buildx gopass gnupg python)
[[ ${SMOKE_VM_TYPE:-vz} != qemu ]] || packages+=(qemu)
[[ ${SMOKE_INSTALL_GO:-0} != 1 ]] || packages+=(go)
for package in "${packages[@]}"; do
    if ! brew list --formula "$package" >/dev/null 2>&1; then
        brew install --formula "$package"
    fi
done
# No shell startup files, gopass stores, Docker contexts or services are changed.
echo 'Ready. Run: eval "$(/opt/homebrew/bin/brew shellenv)"'
echo 'Next: make -C tests/smoke runtime'
