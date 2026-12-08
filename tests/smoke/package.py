#!/usr/bin/env python3
"""Package the on-disk worktree, never the Git index's file contents."""
import argparse
import fnmatch
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TOPS = {'cmd', 'internal', 'docs', 'adr', 'contrib', 'scripts', 'testdata', 'tests', '.github'}
ROOT_FILES = {'README.md', 'LICENSE', 'go.mod', 'go.sum', '.gitignore', '.goreleaser.yaml', 'Makefile'}
DENIED = {'.git', '.ssh', '.aws', '.agents', '.codex', '.gnupg', '.config', '.cache',
          '__pycache__', 'node_modules', 'vendor', 'dist', '.docs_wip', 'password-store',
          'gnupg', 'keyring', 'logs', '.venv', 'venv'}
PATTERNS = ('*.key', '*.pem', '*.p12', '*.pfx', '*.gpg', '*.age', '*.sock', '*.log',
            '*.pyc', '*.tmp', '*.swp', '*.out', '*.tar', '*.tar.gz', '*.zip', '.DS_Store', '*~', '.env*', '.netrc', '.npmrc',
            'id_rsa*', 'id_ed25519*', 'id_ecdsa*', 'credentials.json', 'secrets.yaml')
SECRET = re.compile(rb'(?m)^-----BEGIN (?:[A-Z ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|'
                    rb'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b')


def exclusion(name, data=None):
    p = PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or not p.parts:
        return 'unsafe path'
    if any(part in DENIED for part in p.parts):
        return 'generated or private directory'
    if p.parts[0] not in TOPS and name not in ROOT_FILES:
        return 'outside source allowlist'
    if any(fnmatch.fnmatch(p.name.lower(), pattern.lower()) for pattern in PATTERNS):
        return 'credential or temporary filename'
    if data is not None and SECRET.search(data):
        return 'private key or credential material'
    return None


def snapshot(root=ROOT):
    names = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others',
                                     '--exclude-standard'], cwd=root).split(b'\0')
    files, omitted = {}, {}
    for raw in sorted(set(names)):
        if not raw:
            continue
        name = os.fsdecode(raw)
        reason = exclusion(name)
        path = root / name
        # Do not dereference a symlink in any path component.
        if not reason:
            cursor = root
            for component in PurePosixPath(name).parts:
                cursor = cursor / component
                if cursor.is_symlink():
                    reason = 'symlink'
                    break
        if not reason and not path.exists():
            reason = 'deleted in worktree'
        if not reason and not path.is_file():
            reason = 'not a regular file'
        if not reason:
            data = path.read_bytes()
            reason = exclusion(name, data)
            if not reason:
                files[name] = (data, 0o755 if path.stat().st_mode & 0o111 else 0o644)
        if reason:
            omitted[name] = reason
    return files, omitted


def archive(path, files):
    # Stable archive metadata; actual generated credentials are never inputs.
    with path.open('wb') as out, gzip.GzipFile(fileobj=out, mode='wb', mtime=0, filename='') as gz:
        with tarfile.open(fileobj=gz, mode='w') as tar:
            for name, (data, mode) in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), mode, 0
                tar.addfile(info, io.BytesIO(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=ROOT / 'dist/smoke')
    parser.add_argument('--source-only', action='store_true', help='explicit native-build fallback; no precompiled binaries')
    parser.add_argument('--deploy', action='store_true')
    args = parser.parse_args()
    out = args.out.resolve()
    if out == ROOT or ROOT.is_relative_to(out):
        parser.error('output must not replace the source root or its ancestors')
    out.mkdir(parents=True, exist_ok=True)
    files, omitted = snapshot()
    if any(out == (ROOT / n) or out in (ROOT / n).parents for n in files):
        parser.error('output directory must be outside the snapshot allowlist (normally dist/smoke)')
    manifest = {'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
                'status': subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True),
                'files': {n: hashlib.sha256(d).hexdigest() for n, (d, _) in files.items()},
                'excluded': omitted, 'binaries': 'source-only' if args.source_only else 'darwin/arm64 CGO_ENABLED=0'}
    archive(out / 'source.tar.gz', files)
    artifacts = ['source.tar.gz']
    if not args.source_only:
        with tempfile.TemporaryDirectory(prefix='sshx-snapshot-') as tmp:
            source = Path(tmp)
            for name, (data, mode) in files.items():
                dest = source / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                dest.chmod(mode)
            bins = {}
            for binary in ('sshx', 'sshx-prompt-zenity'):
                dest = source / binary
                env = dict(os.environ, GOOS='darwin', GOARCH='arm64', CGO_ENABLED='0')
                try:
                    subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-o', str(dest),
                                    './cmd/' + binary], cwd=source, env=env, check=True, timeout=600)
                except (subprocess.SubprocessError, OSError) as exc:
                    raise SystemExit('Cross-build failed. No success is recorded. Use --source-only and '
                                     'make -C tests/smoke build on the Mac after installing the Go toolchain: ' + str(exc))
                bins['bin/' + binary] = (dest.read_bytes(), 0o755)
            archive(out / 'darwin-arm64.tar.gz', bins)
            artifacts.append('darwin-arm64.tar.gz')
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    artifacts.append('manifest.json')
    (out / 'checksums.txt').write_text(''.join(hashlib.sha256((out / n).read_bytes()).hexdigest() + '  ' + n + '\n' for n in artifacts))
    print('Packaged current files in', out)
    print('Review manifest.json exclusions and source.tar.gz before transfer; no scanner can identify every possible secret.')
    if args.deploy:
        host = os.environ.get('SMOKE_REMOTE_HOST', '')
        user = os.environ.get('SMOKE_REMOTE_USER', '')
        port = os.environ.get('SMOKE_REMOTE_PORT', '22')
        destination = os.environ.get('SMOKE_REMOTE_DIR', 'sshx-smoke-upload')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', host) or (user and not re.fullmatch(r'[A-Za-z0-9_.-]+', user)):
            parser.error('set SMOKE_REMOTE_HOST to an SSH alias/hostname and optionally SMOKE_REMOTE_USER')
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            parser.error('invalid SMOKE_REMOTE_PORT')
        if not re.fullmatch(r'[A-Za-z0-9_./-]+', destination) or destination.startswith('-'):
            parser.error('SMOKE_REMOTE_DIR must be a simple absolute or home-relative path without spaces')
        remote = (user + '@' if user else '') + host
        subprocess.run(['ssh', '-p', port, remote, 'mkdir -p -- ' + shlex.quote(destination)], check=True, timeout=60)
        # Only the artifacts from this invocation, never stale output files.
        subprocess.run(['scp', '-P', port, *[str(out / n) for n in artifacts + ['checksums.txt']],
                        remote + ':' + destination.rstrip('/') + '/'], check=True, timeout=300)


if __name__ == '__main__':
    main()
