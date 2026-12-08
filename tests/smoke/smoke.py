#!/usr/bin/env python3
"""Native CLI acceptance against two disposable real OpenSSH containers."""
import argparse
import base64
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import time
import uuid

from desktop import desktop_routing, dialog_backend, gui_backend, headless_denied, validate_binary

HERE = Path(__file__).resolve().parent
LABEL = 'org.sshx.smoke.run'
PASSPHRASE = 'sshx-smoke-disposable-passphrase'


def command(argv, env=None, data=None, timeout=60, expected=0):
    p = subprocess.run([str(a) for a in argv], env=env, input=data,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if expected is not None and p.returncode != expected:
        # Never include input (passwords/private keys) or dump provider output.
        raise AssertionError(f'{Path(str(argv[0])).name} exited {p.returncode}, expected {expected}: '
                             + p.stderr.decode(errors='replace')[-2500:])
    return p


def isolated_env(root, graphical=True):
    # Do not inherit Docker/GPG/SSH/askpass/provider overrides from the login shell.
    env = {'PATH': os.environ.get('PATH', '/opt/homebrew/bin:/usr/bin:/bin'), 'LANG': 'C',
           'LC_ALL': 'C', 'SSH_ASKPASS_REQUIRE': 'never', 'HOME': str(root / 'home'), 'GNUPGHOME': str(root / 'gpg'),
           'GOPASS_HOMEDIR': str(root / 'home'), 'GOPASS_CONFIG': str(root / 'gopass-config'),
           'PASSWORD_STORE_DIR': str(root / 'store'), 'GOPASS_CONFIG_NO_MIGRATE': '1', 'CHECKPOINT_DISABLE': '1'}
    for key, name in [('XDG_CONFIG_HOME', 'config'), ('XDG_DATA_HOME', 'data'),
                      ('XDG_STATE_HOME', 'state'), ('XDG_CACHE_HOME', 'cache'),
                      ('XDG_RUNTIME_DIR', 'runtime'), ('TMPDIR', 'tmp')]:
        env[key] = str(root / name)
    if graphical:
        env.update(desktop_routing(os.environ))
    for key in ('HOME', 'GNUPGHOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME',
                'XDG_CACHE_HOME', 'XDG_RUNTIME_DIR', 'TMPDIR'):
        Path(env[key]).mkdir(mode=0o700)
    return env


def canonical_host_key(line):
    fields = line.decode('ascii').split()
    if len(fields) < 2 or fields[0] != 'ssh-ed25519':
        raise AssertionError('unexpected fixture host public key')
    # Registry host pins are exactly algorithm + base64, without .pub comments.
    base64.b64decode(fields[1], validate=True)
    return ' '.join(fields[:2])


def forwarding_policy(bastion, target):
    return {'version': 1, 'require_hostbound': True, 'edges': [
        {'from': {}, 'to': {'hostname': 'bastion', 'username': 'alice', 'host_keys': [bastion]}},
        {'from': {'hostname': 'bastion', 'host_keys': [bastion]},
         'to': {'hostname': 'target', 'username': 'alice', 'host_keys': [target]}}]}


def kill_tree(pid):
    # Only descendants of this test's child, never process-name matching.
    listing = command(['ps', '-axo', 'pid=,ppid=']).stdout.decode().splitlines()
    pairs = [tuple(map(int, row.split())) for row in listing if len(row.split()) == 2]
    owned = {pid}
    for _ in pairs:
        added = {p for p, parent in pairs if parent in owned}
        if added <= owned:
            break
        owned |= added
    for number in sorted(owned, reverse=True):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(number, signal.SIGKILL)


def terminal(argv, env, replies=(), timeout=30, stdin=None, stdout=None):
    """A real controlling TTY; bounded reads, no external expect dependency."""
    ready_r, ready_w = os.pipe()
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.close(ready_w)
            os.read(ready_r, 1)
            os.close(ready_r)
            for path, number, flags in ((stdin, 0, os.O_RDONLY), (stdout, 1, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)):
                if path is not None:
                    opened = os.open(path, flags, 0o600)
                    os.dup2(opened, number)
                    os.close(opened)
            os.execvpe(str(argv[0]), [str(a) for a in argv], env)
        except BaseException:
            os._exit(127)
    os.close(ready_r)
    before = termios.tcgetattr(fd)
    os.write(ready_w, b'1')
    os.close(ready_w)
    output = bytearray()
    pending = list(replies)
    deadline = time.monotonic() + timeout
    status = None
    finished = False
    try:
        while True:
            if time.monotonic() >= deadline:
                raise AssertionError('terminal command timed out: ' + Path(str(argv[0])).name)
            if select.select([fd], [], [], .05)[0]:
                try:
                    chunk = os.read(fd, 8192)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b''
                output.extend(chunk)
                if len(output) > 1024 * 1024:
                    raise AssertionError('terminal output exceeded 1 MiB')
            while pending and pending[0][0] in output:
                _, answer = pending.pop(0)
                os.write(fd, answer)
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                finished = True
                break
        # Drain output already buffered when a fast child exits.
        while select.select([fd], [], [], 0)[0]:
            try:
                chunk = os.read(fd, 8192)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > 1024 * 1024:
                raise AssertionError('terminal output exceeded 1 MiB')
        if termios.tcgetattr(fd) != before:
            raise AssertionError('terminal settings were not restored')
        if pending:
            raise AssertionError(f'expected terminal prompt was not observed; exit={os.waitstatus_to_exitcode(status)}; tail={bytes(output[-1500:])!r}')
        return os.waitstatus_to_exitcode(status), bytes(output).replace(b'\r\n', b'\n')
    finally:
        if not finished:
            kill_tree(pid)
            with contextlib.suppress(ChildProcessError):
                os.waitpid(pid, 0)
        os.close(fd)


class Suite:
    def __init__(self, args):
        self.args = args
        requested_port = int(os.environ.get('SMOKE_PORT', '8022'))
        if not 1024 <= requested_port <= 65535:
            raise ValueError('SMOKE_PORT must be 1024..65535')
        report_dir = Path(os.environ.get('SMOKE_REPORT_DIR', HERE.parents[1] / 'dist/smoke/reports')).resolve()
        session_path = Path(os.environ.get('SMOKE_SESSION_FILE', report_dir.parent / 'session.json')).resolve()
        if session_path.exists():
            raise RuntimeError('a smoke session manifest already exists; run make clean before another run')
        base = '/private/tmp' if sys.platform == 'darwin' else '/tmp'
        self.root = Path(tempfile.mkdtemp(prefix='sx-', dir=base)).resolve()
        self.env = isolated_env(self.root)
        self.token = uuid.uuid4().hex[:12]
        (self.root / '.sshx-smoke-owner').write_text(self.token)
        self.network = 'sshx-smoke-' + self.token
        self.containers = []
        self.results = []
        self.context = os.environ.get('SMOKE_DOCKER_CONTEXT', 'colima-' + os.environ.get('SMOKE_COLIMA_PROFILE', 'sshx-smoke') if sys.platform == 'darwin' else 'default')
        self.docker_env = {k: v for k, v in os.environ.items() if not k.startswith('DOCKER_')}
        self.docker_config = self.root / 'docker'
        self.docker_config.mkdir(mode=0o700)
        (self.docker_config / 'config.json').write_text(json.dumps(
            {'cliPluginsExtraDirs': ['/opt/homebrew/lib/docker/cli-plugins']} if sys.platform == 'darwin' else {}))
        self.sshx = Path(os.environ.get('SSHX', HERE.parents[1] / 'dist/smoke/bin/sshx')).resolve()
        self.helper = Path(os.environ.get('HELPER', HERE.parents[1] / 'dist/smoke/bin/sshx-prompt-zenity')).resolve()
        self.port = requested_port
        self.registry = Path(self.env['XDG_CONFIG_HOME']) / 'sshx/agent.json'
        self.report_dir = Path(os.environ.get('SMOKE_REPORT_DIR', HERE.parents[1] / 'dist/smoke/reports')).resolve()
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.session = Path(os.environ.get('SMOKE_SESSION_FILE', self.report_dir.parent / 'session.json')).resolve()
        self.session.parent.mkdir(parents=True, exist_ok=True)
        if self.session.exists():
            raise RuntimeError('a smoke session manifest already exists; run make clean before another run')
        self.session.write_text(json.dumps({'root': str(self.root), 'token': self.token, 'network': self.network,
                                           'context': self.context, 'docker_config': str(self.docker_config), 'containers': [], 'network_created': False}))
        self.session.chmod(0o600)

    def docker(self, *args, **kw):
        return command(['docker', '--config', str(self.docker_config), '--context', 'sshx-fixture', *args], env=self.docker_env, **kw)

    def run(self, *args, **kw):
        return command(args, env=self.env, **kw)

    def cli(self, *args, **kw):
        return self.run(self.sshx, *args, **kw)

    def set_config(self, key, value):
        # Cobra otherwise parses a value beginning with '-' as a CLI flag.
        return self.cli('config', 'set', '--', key, value)

    def case(self, name, test):
        try:
            test()
            self.results.append({'test': name, 'status': 'PASS'})
            print('PASS:', name, flush=True)
        except Exception as exc:
            self.results.append({'test': name, 'status': 'FAIL', 'reason': str(exc)})
            print('FAIL:', name, str(exc), flush=True)

    def skip(self, name, reason):
        self.results.append({'test': name, 'status': 'SKIP', 'reason': reason})
        print('SKIP:', name, '-', reason, flush=True)

    def check_tty(self, args, marker=b'', replies=(), code=0):
        status, output = terminal([self.sshx, *args], self.env, replies)
        assert status == code, f'exit={status}, expected={code}; tail={output[-1500:]!r}'
        assert marker in output, f'missing output marker {marker!r}'
        return output

    def setup(self):
        for tool in ('docker', 'gpg', 'gpgconf', 'gopass', 'ssh', 'ssh-keygen', 'ssh-add'):
            if not shutil.which(tool):
                raise RuntimeError('missing prerequisite: ' + tool)
        if not self.sshx.is_file() or not os.access(self.sshx, os.X_OK):
            raise RuntimeError('set SSHX to the native executable or run make build')
        description = command(['file', str(self.sshx)]).stdout.decode()
        validate_binary(description, 'SSHX')
        if self.args.gui:
            self.check_gui_environment()
        self.binary_description = description.strip()
        self.versions = {
            'gopass': self.run('gopass', '--version').stdout.decode().splitlines()[0],
            'gpg': self.run('gpg', '--version').stdout.decode().splitlines()[0],
            'host_ssh': self.run('ssh', '-V').stderr.decode().strip()}
        endpoint = json.loads(command(['docker', 'context', 'inspect', self.context], env=self.docker_env).stdout)[0]['Endpoints']['docker']['Host']
        if not endpoint.startswith('unix:///'):
            raise RuntimeError('smoke runtime must be a local Unix-socket Docker/Colima context')
        command(['docker', '--config', str(self.docker_config), 'context', 'create', 'sshx-fixture', '--docker', 'host=' + endpoint], env=self.docker_env)
        self.docker('info', '--format', '{{.OSType}}/{{.Architecture}}')
        # Explicit IPv4 bind preflight. Docker's bind below remains authoritative.
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', self.port))
        self.run('gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase-fd', '0',
                 '--quick-generate-key', 'sshx-smoke@example.invalid', 'rsa2048', 'encr', '0', data=b'\n')
        self.run('gopass', 'init', '--path', self.root / 'store', '--storage', 'fs', '--crypto', 'gpgcli',
                 'sshx-smoke@example.invalid')
        self.keys = {}
        for name in ('alice', 'bob', 'encrypted', 'rogue'):
            key = self.root / name
            self.run('ssh-keygen', '-q', '-t', 'ed25519', '-N', PASSPHRASE if name == 'encrypted' else '', '-f', key)
            self.keys[name] = key
        self.passwords = {'alice': 'sx-' + uuid.uuid4().hex, 'bob': 'sx-' + uuid.uuid4().hex}
        fixture = self.root / 'fixture'
        fixture.mkdir(mode=0o700)
        (fixture / 'passwords').write_text(''.join(u + ':' + p + '\n' for u, p in self.passwords.items()))
        (fixture / 'passwords').chmod(0o600)
        for user in ('alice', 'bob'):
            (fixture / (user + '.pub')).write_bytes((self.keys[user].with_suffix('.pub')).read_bytes() + self.keys['encrypted'].with_suffix('.pub').read_bytes())
        image = 'sshx-smoke-server:' + self.token
        self.image = image
        arch = os.environ.get('SMOKE_PLATFORM', 'linux/arm64' if platform.machine() in ('arm64', 'aarch64') else 'linux/amd64')
        self.docker('build', '--platform', arch, '--label', LABEL + '=' + self.token, '--build-arg', 'BASE_IMAGE=' + os.environ.get('SMOKE_BASE_IMAGE', 'debian:trixie-slim'), '-t', image, str(HERE / 'server'), timeout=600)
        doc = json.loads(self.session.read_text())
        doc['image'] = image
        self.session.write_text(json.dumps(doc))
        self.docker('network', 'create', '--driver', 'bridge', '--opt', 'com.docker.network.bridge.host_binding_ipv4=127.0.0.1', '--label', LABEL + '=' + self.token, self.network)
        doc['network_created'] = True
        self.session.write_text(json.dumps(doc))
        for role in ('target', 'bastion'):
            name = self.network + '-' + role
            args = ['create', '--name', name, '--label', LABEL + '=' + self.token, '--network', self.network,
                    '--network-alias', role, '--security-opt', 'no-new-privileges:true']
            if role == 'bastion':
                args += ['--publish', f'127.0.0.1:{self.port}:22']
            self.docker(*args, image)
            self.containers.append(name)
            doc = json.loads(self.session.read_text())
            doc['containers'] = self.containers
            doc['image'] = image
            self.session.write_text(json.dumps(doc))
            self.docker('cp', str(fixture) + '/.', name + ':/fixture/')
            self.docker('start', name)
            deadline = time.monotonic() + 30
            while True:
                probe = self.docker('exec', name, '/usr/sbin/sshd', '-t', expected=None)
                host = self.docker('exec', name, 'cat', '/etc/ssh/ssh_host_ed25519_key.pub', expected=None)
                if probe.returncode == host.returncode == 0 and host.stdout.startswith(b'ssh-ed25519 '):
                    break
                if time.monotonic() > deadline:
                    raise AssertionError('sshd startup deadline exceeded')
                time.sleep(.2)
            setattr(self, role + '_key', canonical_host_key(host.stdout))
        self.wait_endpoint()
        self.server_version = self.docker('exec', self.containers[0], 'ssh', '-V').stderr.decode().strip()
        self.server_arch = self.docker('exec', self.containers[0], 'uname', '-m').stdout.decode().strip()
        self.image_id = json.loads(self.docker('image', 'inspect', image).stdout)[0]['Id']
        known = f'[127.0.0.1]:{self.port} {self.bastion_key}\ntarget {self.target_key}\n'
        self.known = self.root / 'known_hosts'
        self.known.write_text(known)
        # Pin through Docker's authenticated control channel, never blind keyscan.
        self.docker('cp', str(self.known), self.containers[1] + ':/etc/ssh/smoke_known_hosts')
        pub = self.keys['alice'].with_suffix('.pub')
        self.docker('cp', str(pub), self.containers[1] + ':/etc/ssh/smoke_identity.pub')
        self.docker('exec', self.containers[1], 'chmod', '0644', '/etc/ssh/smoke_known_hosts', '/etc/ssh/smoke_identity.pub')
        self.config = self.root / 'ssh_config'
        self.config.write_text(f'''Host smoke-alice
 User alice
Host smoke-bob
 User bob
Host *
 HostName 127.0.0.1
 Port {self.port}
 User alice
 UserKnownHostsFile {self.known}
 GlobalKnownHostsFile /dev/null
 StrictHostKeyChecking yes
 ConnectTimeout 5
 ConnectionAttempts 1
 IgnoreUnknown UseKeychain
 UseKeychain no
 AddKeysToAgent no
 ControlMaster no
 ControlPath none
 ForwardAgent no
 IdentitiesOnly yes
 IdentityFile {pub}
 PasswordAuthentication no
 KbdInteractiveAuthentication no
 PreferredAuthentications publickey
 LogLevel ERROR
''')
        self.opts = f'-F /dev/null -o IgnoreUnknown=UseKeychain -o UseKeychain=no -o AddKeysToAgent=no -p {self.port} -o UserKnownHostsFile={self.known} -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o ConnectTimeout=5 -o PubkeyAuthentication=no -o PreferredAuthentications=password -o KbdInteractiveAuthentication=no -o NumberOfPasswordPrompts=1'
        for user in ('alice', 'bob'):
            self.run('gopass', 'insert', '--multiline', 'passwords/first/' + user + '@127.0.0.1', data=(self.passwords[user] + '\n').encode())
        for name in ('alice', 'encrypted'):
            self.run('gopass', 'insert', '--multiline', 'keys/' + name, data=self.keys[name].read_bytes())
        self.run('gopass', 'insert', '--multiline', 'bad/first/alice@127.0.0.1', data=b'wrong-disposable-password\n')
        self.set_config('credential-backend', 'gopass')
        self.set_config('options', self.opts)

    def wait_endpoint(self, timeout=30):
        mapping = json.loads(self.docker('inspect', self.containers[1]).stdout)[0]
        bindings = mapping['NetworkSettings']['Ports'].get('22/tcp') or []
        if bindings != [{'HostIp': '127.0.0.1', 'HostPort': str(self.port)}]:
            raise AssertionError('SSH port is not published exclusively on the expected IPv4 loopback endpoint: ' + repr(bindings))
        deadline = time.monotonic() + timeout
        last_error = 'no SSH banner'
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=.5) as conn:
                    conn.settimeout(.5)
                    banner = conn.recv(256)
                    if banner.startswith(b'SSH-'):
                        print(f'PASS: published OpenSSH ready at 127.0.0.1:{self.port}', flush=True)
                        self.results.append({'test': 'published OpenSSH readiness', 'status': 'PASS'})
                        return
                    last_error = 'unexpected banner ' + repr(banner)
            except OSError as exc:
                last_error = str(exc)
            time.sleep(.1)
        raise AssertionError(f'published OpenSSH at 127.0.0.1:{self.port} unreachable after {timeout}s: {last_error}; check Colima port forwarding and retained server logs')

    def password(self, user='alice', ui='none', remote='printf PASSWORD_OK', scope='passwords'):
        return ['ssh', ('first/' if ui == 'none' else '') + user + '@127.0.0.1', '--credential-backend', 'gopass', '--gopass-prefix', scope,
                '--ui', ui, '--options', self.opts, remote]

    def register(self, name='alice', constrained=False):
        if self.registry.exists():
            self.registry.unlink()
        args = ['agent', 'register', name, '--backend', 'gopass', '--reference', 'keys/' + name, '--enable']
        if constrained:
            args += ['--destination', 'alice@127.0.0.1', '--port', str(self.port), '--known-hosts', str(self.known)]
        else:
            args += ['--unrestricted-local']
        if name == 'encrypted':
            self.check_tty(args, b'Enabled: true', [(b'SSH key passphrase: ', (PASSPHRASE + '\n').encode())])
        else:
            self.cli(*args)

    def ssh(self, user='alice', identity=None):
        return ['ssh', '-F', str(self.config), '-o', 'BatchMode=yes', '-l', user,
                *(['-i', str(identity)] if identity else []), '127.0.0.1']

    def agent(self, remote='printf AGENT_OK', flags=()):
        p = self.cli('agent', 'run', *flags, '--', *self.ssh(), remote)
        assert p.stdout == b'AGENT_OK', p.stdout

    def tests(self):
        def stored():
            p = self.run('gopass', 'show', '--password', '--', 'passwords/first/alice@127.0.0.1')
            assert p.stdout.rstrip() == self.passwords['alice'].encode()
            assert b'alice@127.0.0.1' in self.cli('credentials', 'list', '--credential-backend', 'gopass', '--gopass-prefix', 'passwords').stdout
            assert str(self.root).encode() in self.cli('config', 'path').stdout
            assert self.opts in self.cli('config', 'get', 'options').stdout.decode()
        self.case('isolated gopass and sshx configuration', stored)
        def config_roundtrip():
            self.set_config('ssh.ui', 'shell')
            assert self.cli('config', 'get', 'ssh.ui').stdout.strip() == b'"shell"'
            self.cli('config', 'unset', 'ssh.ui')
            assert b'"none"' in self.cli('config', 'get', 'ssh.ui', '--effective').stdout
        self.case('configuration set/get/unset and default restoration', config_roundtrip)
        def profiles():
            opts = f'-F {self.config} -o PubkeyAuthentication=no -o PasswordAuthentication=yes -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1'
            for user in ('alice', 'bob'):
                self.run('gopass', 'insert', '--multiline', 'profiles/smoke-' + user, data=(self.passwords[user] + '\n').encode())
                self.check_tty(['ssh', 'profiles/smoke-' + user, '--ui', 'none', '--options', opts,
                                'printf PROFILE_$(id -un)'], ('PROFILE_' + user).encode())
        self.case('two isolated OpenSSH connection profiles', profiles)
        for user in ('alice', 'bob'):
            self.case('password-only SSH ' + user, lambda user=user: self.check_tty(self.password(user), b'PASSWORD_OK'))
        self.case('remote exit status preserved', lambda: self.check_tty(self.password(remote='exit 23'), code=23))
        def negative():
            code, output = terminal([self.sshx, *self.password(scope='bad')], self.env)
            assert code != 0, 'incorrect password authenticated'
            assert b'permission denied' in output.lower(), 'failure was not an authentication denial'
        self.case('invalid password rejected', negative)
        def selector():
            self.run('gopass', 'insert', '--multiline', 'passwords/second/alice@127.0.0.1', data=(self.passwords['alice'] + '\n').encode())
            self.check_tty(self.password(ui='shell'), b'PASSWORD_OK', [(b'Choice (0 cancels):', b'2\n')])
            self.check_tty(self.password(ui='shell'), replies=[(b'Choice (0 cancels):', b'0\n')], code=130)
        self.case('terminal picker selects and cancels before real SSH', selector)
        # A shell command over an allocated remote PTY avoids distro-dependent PS1 matching.
        self.case('real remote interactive PTY', lambda: self.check_tty(
            self.password()[:-1] + ['-tt', 'env PS1=SX_PROMPT /bin/bash --noprofile --norc -i'],
            b'INTERACTIVE_OK', [(b'SX_PROMPT', b'printf INTERACTIVE_%s OK; exit\n')]))
        def redirected():
            source, dest = self.root / 'stream-in', self.root / 'stream-out'
            source.write_bytes(bytes(range(256)) * 16)
            code, diagnostic = terminal([self.sshx, *self.password(remote='cat')], self.env, stdin=source, stdout=dest)
            assert code == 0, f'binary transfer exited {code}; tail={diagnostic[-1500:]!r}'
            assert source.read_bytes() == dest.read_bytes(), 'redirected binary stream was altered'
        self.case('binary stdin/stdout with a separate controlling terminal', redirected)
        self.case('missing desktop helper fails before connection', lambda: self.check_tty(
            self.password(ui='desktop')[:-1] + ['--prompt-helper', str(self.root / 'missing-helper'), 'printf PASSWORD_OK'], code=1))
        def host_failure(changed):
            path = self.root / ('changed_hosts' if changed else 'empty_hosts')
            path.write_text(f'[127.0.0.1]:{self.port} {self.target_key}\n' if changed else '')
            args = self.password()
            args[args.index(self.opts)] = self.opts.replace(str(self.known), str(path))
            status, out = terminal([self.sshx, *args], self.env)
            assert status != 0 and b'PASSWORD_OK' not in out
            assert b'Host key verification failed' in out or b'REMOTE HOST IDENTIFICATION HAS CHANGED' in out, 'failure was not host-key verification'
        self.case('unknown host key denied', lambda: host_failure(False))
        self.case('changed host key denied', lambda: host_failure(True))
        def native_key(user):
            p = self.run(*self.ssh(user, self.keys[user]), 'printf KEY_OK')
            assert p.stdout == b'KEY_OK'
        self.case('OpenSSH private key baseline alice', lambda: native_key('alice'))
        self.case('OpenSSH private key baseline bob', lambda: native_key('bob'))
        def invalid_key():
            p = self.run(*self.ssh(identity=self.keys['rogue']), 'printf KEY_OK', expected=None)
            assert p.returncode != 0 and b'KEY_OK' not in p.stdout, 'unauthorized public key authenticated'
            assert b'Permission denied' in p.stderr, 'failure was not an authentication denial'
        self.case('unauthorized private key rejected', invalid_key)
        def raw_agent():
            self.register()
            self.agent()
            self.cli('agent', 'run', '--', 'ssh-add', '-T', str(self.keys['alice']) + '.pub')
            assert not list(Path(self.env['XDG_RUNTIME_DIR']).rglob('agent.sock')), 'command-scoped socket survived child exit'
        self.case('registered gopass key, real SSH and signature verification', raw_agent)
        self.case('destination-constrained real SSH', lambda: (self.register(constrained=True), self.agent()))
        def encrypted():
            self.register('encrypted')
            helper = self.root / 'fixture-helper'
            helper.write_text('#!' + sys.executable + '\nimport sys,json,base64\nr=json.load(sys.stdin)\n'
                              'assert r["version"]==1\n'
                              'o={"version":1,"request_id":r["request_id"],"approved":True}\n'
                              'if r["operation"]=="passphrase":o["passphrase"]=base64.b64encode(' + repr(PASSPHRASE.encode()) + ').decode()\n'
                              'print(json.dumps(o))\n')
            helper.chmod(0o700)
            # IdentitiesOnly requires this exact public key, not the alice key.
            saved = self.config.read_text()
            self.config.write_text(saved.replace(str(self.keys['alice']) + '.pub', str(self.keys['encrypted']) + '.pub'))
            try:
                self.agent(flags=['--prompt-helper', str(helper)])
            finally:
                self.config.write_text(saved)
        self.case('encrypted gopass key (scripted passphrase helper, not native GUI)', encrypted)
        def forwarding():
            self.register()
            doc = json.loads(self.registry.read_text())
            key = doc['keys'][0]
            key['policy'] = 'destination-constrained'
            key['destinations'] = forwarding_policy(self.bastion_key, self.target_key)
            self.registry.write_text(json.dumps(doc))
            self.registry.chmod(0o600)
            remote = 'ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -i /etc/ssh/smoke_identity.pub -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/ssh/smoke_known_hosts -o GlobalKnownHostsFile=/dev/null alice@target "printf AGENT_OK"'
            outer = self.ssh()
            outer.insert(1, '-A')
            p = self.cli('agent', 'run', '--allow-forwarding', '--', *outer, remote)
            assert p.stdout == b'AGENT_OK', p.stdout
            denied = self.cli('agent', 'run', '--', *outer, remote, expected=None)
            assert denied.returncode != 0, 'forwarding worked without opt-in'
        self.case('two real hosts: constrained forwarded signing and default denial', forwarding)
        self.case('agent identity management and shutdown', self.management)
        self.case('TCP forwarding to private target', self.tcp_forward)
        self.case('SCP round-trip with password', self.scp)
        self.skip('native agent SSH certificates/CA pins', 'explicitly unsupported by sshx; no certificate acceptance is invented')
        self.skip('Secret Service / KWallet backend',
                  'not a native macOS backend' if sys.platform == 'darwin' else 'this fixture selects isolated gopass; desktop wallet integration is a separate suite')
        self.skip('headless helper denial', 'run make headless separately; the normal suite preserves the graphical session')
        self.skip('age provider variant', 'this reproducible fixture selects the existing GnuPG integration')
        if self.args.gui:
            self.case('native GUI selection, approval and decryption (human interaction)', self.gui)
        else:
            self.skip('native GUI selection, approval and decryption', 'use make gui from a graphical terminal; scripted helper is not GUI evidence')

    def management(self):
        if self.registry.exists():
            self.registry.unlink()
        sock = Path(self.env['XDG_RUNTIME_DIR']) / 'shared.sock'
        proc = subprocess.Popen([str(self.sshx), 'agent', 'start', '--foreground', '--socket', str(sock), '--allow-key-mutations'],
                                env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not sock.exists():
                assert proc.poll() is None, 'foreground agent exited before readiness'
                assert time.monotonic() < deadline, 'agent readiness deadline exceeded'
                time.sleep(.05)
            env = dict(self.env, SSH_AUTH_SOCK=str(sock))
            self.cli('agent', 'env', '--socket', str(sock))
            self.cli('agent', 'status', '--socket', str(sock))
            command(['ssh-add', str(self.keys['alice'])], env=env)
            listed = command(['ssh-add', '-L'], env=env).stdout
            assert self.keys['alice'].with_suffix('.pub').read_bytes().split()[1] in listed
            command(['ssh-add', '-T', str(self.keys['alice']) + '.pub'], env=env)
            command(['ssh-add', '-d', str(self.keys['alice']) + '.pub'], env=env)
            assert command(['ssh-add', '-l'], env=env, expected=None).returncode == 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                kill_tree(proc.pid)
                proc.wait(timeout=5)
            if proc.stderr:
                proc.stderr.close()
        assert not sock.exists(), 'agent did not remove its socket on SIGTERM'

    def tcp_forward(self):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        args = self.ssh(identity=self.keys['alice'])
        args[1:1] = ['-N', '-o', 'ExitOnForwardFailure=yes', '-L', f'127.0.0.1:{port}:target:22']
        p = subprocess.Popen(args, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=1) as conn:
                        assert conn.recv(256).startswith(b'SSH-'), 'forward did not reach SSH server'
                        break
                except (ConnectionRefusedError, TimeoutError):
                    assert p.poll() is None and time.monotonic() < deadline, 'TCP forwarding failed'
                    time.sleep(.1)
        finally:
            p.terminate()
            p.wait(timeout=5)
            p.stderr.close()

    def scp(self):
        upload = self.root / 'upload'
        upload.write_bytes(bytes(range(256)) * 16)
        download = self.root / 'download'
        opts = self.opts.replace('-p ' + str(self.port), '-P ' + str(self.port))
        args = ['scp', 'alice@127.0.0.1', '--credential-backend', 'gopass', '--gopass-prefix', 'passwords', '--options', opts]
        # An exact entry avoids ambiguous picker behavior in the legacy SCP command.
        args[1] = 'first/alice@127.0.0.1'
        self.check_tty([*args, str(upload), ':/tmp/roundtrip'], b'')
        self.check_tty([*args, ':/tmp/roundtrip', str(download)], b'')
        assert hashlib.sha256(upload.read_bytes()).digest() == hashlib.sha256(download.read_bytes()).digest()

    def check_gui_environment(self):
        if not self.helper.is_file() or not os.access(self.helper, os.X_OK):
            raise RuntimeError('set HELPER to the native executable or run make build')
        kind = command(['file', str(self.helper)]).stdout.decode()
        validate_binary(kind, 'HELPER')
        self.desktop_backend = gui_backend(self.env)
        if sys.platform == 'darwin':
            console = self.run('stat', '-f', '%Su', '/dev/console').stdout.strip()
            account = self.run('id', '-un').stdout.strip()
            if console != account:
                raise RuntimeError('macOS GUI checks require a graphical login as this account')

    def gui(self):
        self.check_gui_environment()
        print('GUI: choose the second alice entry within 30 seconds.', flush=True)
        self.check_tty(self.password(ui='desktop')[:-1] + ['--prompt-helper', str(self.helper), 'printf PASSWORD_OK'], b'PASSWORD_OK')
        print('GUI: cancel the next picker.', flush=True)
        self.check_tty(self.password(ui='desktop')[:-1] + ['--prompt-helper', str(self.helper), 'printf PASSWORD_OK'], code=130)
        # Exercise the actual native version-1 entry and approval adapter via signing.
        self.register('encrypted')
        doc = json.loads(self.registry.read_text())
        doc['keys'][0]['confirm'] = True
        self.registry.write_text(json.dumps(doc))
        print('GUI: allow signing, then enter the disposable passphrase: ' + PASSPHRASE, flush=True)
        self.cli('agent', 'run', '--prompt-helper', str(self.helper), '--', 'ssh-add', '-T', str(self.keys['encrypted']) + '.pub')

    def close(self):
        # Save server logs before removing only resources matching this run's label.
        errors = []
        for name in self.containers:
            try:
                log = self.docker('logs', name, expected=None)
                (self.report_dir / (name + '.log')).write_bytes(log.stdout + log.stderr)
                self.report_dir.joinpath(name + '.log').chmod(0o600)
            except Exception as exc:
                errors.append(str(exc))
        try:
            cleanup(json.loads(self.session.read_text()))
            self.session.unlink()
        except Exception as exc:
            errors.append(str(exc))
        self.results.append({'test': 'cleanup', 'status': 'FAIL' if errors else 'PASS', 'reason': '; '.join(errors)})
        print(('FAIL' if errors else 'PASS') + ': cleanup' + (': ' + '; '.join(errors) if errors else ''), flush=True)
        report = {'platform': platform.platform(), 'tool_versions': getattr(self, 'versions', {}),
                  'sshx_sha256': hashlib.sha256(self.sshx.read_bytes()).hexdigest() if self.sshx.is_file() else None, 'binary': getattr(self, 'binary_description', str(self.sshx)),
                  'server_version': getattr(self, 'server_version', None), 'server_arch': getattr(self, 'server_arch', None),
                  'image_id': getattr(self, 'image_id', None), 'docker_context': self.context, 'gui_requested': self.args.gui,
                  'desktop': {'backend': getattr(self, 'desktop_backend', None),
                              'session_type': os.environ.get('XDG_SESSION_TYPE', 'aqua' if sys.platform == 'darwin' else 'unknown'),
                              'x11_routing': bool(self.env.get('DISPLAY')), 'wayland_routing': bool(self.env.get('WAYLAND_DISPLAY'))}, 'results': self.results}
        path = self.report_dir / (self.token + '.json')
        path.write_text(json.dumps(report, indent=2) + '\n')
        path.chmod(0o600)
        print('Report:', path, flush=True)


def cleanup(doc):
    token = doc['token']
    root = Path(doc['root'])
    if not re.fullmatch('[a-f0-9]{12}', token) or root.is_symlink() or root.name[:3] != 'sx-' or root.parent not in (Path('/tmp'), Path('/private/tmp')):
        raise RuntimeError('invalid session manifest; refusing cleanup')
    if not root.is_dir() or root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
        raise RuntimeError('untrusted smoke root')
    marker = root / '.sshx-smoke-owner'
    if marker.is_symlink() or marker.read_text() != token:
        raise RuntimeError('smoke root ownership marker mismatch')
    docker_env = {k: v for k, v in os.environ.items() if not k.startswith('DOCKER_')}
    prefix = ['docker']
    if 'docker_config' in doc:
        private_config = Path(doc['docker_config'])
        if private_config != root / 'docker' or private_config.is_symlink():
            raise RuntimeError('invalid private Docker configuration path')
        prefix += ['--config', str(private_config), '--context', 'sshx-fixture']
    else:
        prefix += ['--context', doc['context']]
    def docker(*args):
        return command([*prefix, *args], env=docker_env)
    for kind, names in [('container', doc.get('containers', [])), ('network', [doc['network']] if doc.get('network_created', True) else []), ('image', [doc.get('image', '')])]:
        for name in names:
            if not name:
                continue
            probe = command([*prefix, kind, 'inspect', name], env=docker_env, expected=None)
            if probe.returncode:
                # Missing resources are fine, but an unavailable daemon is not success.
                docker('info', '--format', '{{.OSType}}')
                continue
            item = json.loads(probe.stdout)[0]
            labels = item.get('Config', {}).get('Labels', {}) if kind in ('container', 'image') else item.get('Labels', {})
            if (labels or {}).get(LABEL) != token:
                raise RuntimeError('ownership label mismatch: ' + name)
            docker(kind, 'rm', *(['-f'] if kind == 'container' else []), name)
    if root.exists():
        env = {'PATH': os.environ.get('PATH', ''), 'HOME': str(root / 'home'), 'GNUPGHOME': str(root / 'gpg')}
        if (root / 'gpg' / 'pubring.kbx').exists() or (root / 'gpg' / 'private-keys-v1.d').exists():
            command(['gpgconf', '--homedir', str(root / 'gpg'), '--kill', 'gpg-agent'], env=env)
        shutil.rmtree(root)


def headless_probe():
    if sys.platform == 'darwin':
        console = command(['stat', '-f', '%u', '/dev/console']).stdout.strip()
        if console == str(os.geteuid()).encode():
            raise RuntimeError('this account is still logged into the graphical console; log out first')
    elif sys.platform != 'linux':
        raise RuntimeError('headless helper probe supports Linux and macOS ARM64')
    helper = Path(os.environ.get('HELPER', HERE.parents[1] / 'dist/smoke/bin/sshx-prompt-zenity')).resolve()
    kind = command(['file', str(helper)]).stdout.decode()
    validate_binary(kind, 'HELPER')
    backend = dialog_backend()
    base = '/private/tmp' if sys.platform == 'darwin' else '/tmp'
    with tempfile.TemporaryDirectory(prefix='sx-', dir=base) as tmp:
        # On Linux isolate all display/bus routing and default Wayland socket
        # discovery. Never unset the operator's environment or log them out.
        env = isolated_env(Path(tmp).resolve(), graphical=False)
        request = {'version': 1, 'request_id': os.urandom(32).hex(), 'operation': 'confirm',
                   'key_fingerprint': 'SHA256:' + base64.b64encode(bytes(32)).decode().rstrip('='),
                   'data_digest': hashlib.sha256(b'synthetic headless smoke request').hexdigest(),
                   'algorithm': 'ssh-ed25519', 'destination': {'status': 'unknown'}}
        result = command([helper], env=env, data=json.dumps(request).encode(), timeout=35, expected=None)
        status = 'PASS' if headless_denied(result.returncode, result.stdout, request['request_id']) else 'FAIL'
        report = {'platform': platform.platform(), 'test': 'native headless helper denies', 'status': status,
                  'backend': backend, 'mode': 'logged-out macOS account' if sys.platform == 'darwin' else 'isolated Linux desktop routing',
                  'returncode': result.returncode, 'stdout_bytes': len(result.stdout),
                  'denial_form': 'protocol response' if result.returncode == 0 else 'helper error',
                  'stderr': result.stderr.decode(errors='replace')}
    directory = Path(os.environ.get('SMOKE_REPORT_DIR', HERE.parents[1] / 'dist/smoke/reports')).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ('headless-' + uuid.uuid4().hex[:12] + '.json')
    path.write_text(json.dumps(report, indent=2) + '\n')
    path.chmod(0o600)
    print(status + ': native headless helper denial; report: ' + str(path))
    return 0 if status == 'PASS' else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['run', 'clean', 'probe-headless'])
    parser.add_argument('--gui', action='store_true')
    parser.add_argument('--allow-linux', action='store_true', help='compatibility flag; Linux is supported directly')
    args = parser.parse_args()
    if not __debug__:
        parser.error('smoke assertions require Python without -O/PYTHONOPTIMIZE')
    if args.action == 'probe-headless':
        try:
            raise SystemExit(headless_probe())
        except (RuntimeError, AssertionError, OSError, subprocess.SubprocessError) as exc:
            parser.error(str(exc))
    if args.action == 'clean':
        session = Path(os.environ.get('SMOKE_SESSION_FILE', HERE.parents[1] / 'dist/smoke/session.json'))
        if session.exists():
            cleanup(json.loads(session.read_text()))
            session.unlink()
        else:
            print('No smoke session to clean.')
        return
    if not (sys.platform == 'darwin' and platform.machine() == 'arm64') and sys.platform != 'linux':
        parser.error('run on native Linux or macOS ARM64')
    def interrupted(signum, frame):
        raise KeyboardInterrupt('signal ' + str(signum))
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, interrupted)
    try:
        suite = Suite(args)
    except (ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    try:
        suite.setup()
        suite.tests()
    except (Exception, KeyboardInterrupt) as exc:
        suite.results.append({'test': 'setup/orchestration', 'status': 'FAIL', 'reason': str(exc)})
        print('FAIL: setup/orchestration:', exc, flush=True)
    finally:
        suite.close()
    raise SystemExit(1 if any(row['status'] == 'FAIL' for row in suite.results) else 0)


if __name__ == '__main__':
    main()
