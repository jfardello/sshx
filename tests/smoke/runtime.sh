#!/bin/bash
set -euo pipefail
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || { echo 'runtime provisioning requires native macOS ARM64' >&2; exit 1; }
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:$PATH"
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS_VERIFY DOCKER_CERT_PATH
profile=${SMOKE_COLIMA_PROFILE:-sshx-smoke}
[[ $profile =~ ^sshx-smoke(-[a-zA-Z0-9_-]+)?$ ]] || { echo 'profile must be sshx-smoke or sshx-smoke-<suffix>' >&2; exit 1; }
case ${1:-start} in
  start)
    vm=${SMOKE_VM_TYPE:-vz}
    case $vm in vz|qemu) ;; *) echo 'SMOKE_VM_TYPE must be vz or qemu' >&2; exit 1 ;; esac
    if [[ $vm == qemu ]] && ! command -v qemu-system-aarch64 >/dev/null; then
        echo 'QEMU fallback needs: SMOKE_VM_TYPE=qemu make bootstrap' >&2
        exit 1
    fi
    # --activate=false preserves the caller's active Docker context.
    colima start "$profile" --activate=false --runtime docker --arch aarch64 \
      --vm-type "$vm" --cpus "${SMOKE_CPUS:-2}" --memory "${SMOKE_MEMORY:-2}" --disk "${SMOKE_DISK:-10}"
    ;;
  stop)
    # Refuse to stop a VM hosting any container outside this smoke suite.
    ids=$(docker --context "colima-$profile" ps -q)
    for id in $ids; do
      label=$(docker --context "colima-$profile" inspect --format '{{index .Config.Labels "org.sshx.smoke.run"}}' "$id")
      [[ $label =~ ^[a-f0-9]{12}$ ]] || { echo 'refusing to stop a profile containing unrelated containers' >&2; exit 1; }
    done
    colima stop "$profile"
    ;;
  *) echo 'usage: runtime.sh [start|stop]' >&2; exit 1 ;;
esac
