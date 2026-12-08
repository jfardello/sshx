"""Local orchestration checks; these are not Docker or macOS usability results."""
import json
import os
from pathlib import Path
import subprocess
import socket
import threading
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from package import archive, exclusion, snapshot
from smoke import HERE, LABEL, Suite, canonical_host_key, cleanup, forwarding_policy, isolated_env, terminal


class SnapshotTests(unittest.TestCase):
    def test_disk_changes_untracked_and_secret_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(['git', 'init', '-q', tmp], check=True)
            (root / 'cmd').mkdir()
            (root / 'cmd/main.go').write_text('original')
            (root / 'cmd/deleted.go').write_text('deleted')
            subprocess.run(['git', '-C', tmp, 'add', '.'], check=True)
            (root / 'cmd/main.go').write_text('uncommitted change')
            (root / 'cmd/deleted.go').unlink()
            (root / 'cmd/new.go').write_text('untracked source')
            (root / 'cmd/id_ed25519').write_text('private')
            (root / 'cmd/accident.txt').write_text('-----BEGIN OPENSSH PRIVATE KEY-----\nprivate')
            (root / 'cmd/link.go').symlink_to('/etc/passwd')
            (root / '.aws').mkdir()
            (root / '.aws/credentials').write_text('private')
            files, omitted = snapshot(root)
            self.assertEqual(files['cmd/main.go'][0], b'uncommitted change')
            self.assertIn('cmd/new.go', files)
            for name in ('cmd/id_ed25519', 'cmd/accident.txt', 'cmd/link.go', '.aws/credentials', 'cmd/deleted.go'):
                self.assertNotIn(name, files)
                self.assertIn(name, omitted)

    def test_archive_permissions_and_repeatability(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / 'one.tgz', Path(tmp) / 'two.tgz'
            files = {'tests/smoke/run.sh': (b'#!/bin/sh\n', 0o755)}
            archive(first, files)
            archive(second, files)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as tar:
                self.assertEqual(tar.getmember('tests/smoke/run.sh').mode, 0o755)

    def test_unsafe_names(self):
        for name in ('../outside', '/absolute', 'dist/cache', 'tests/smoke/.env', 'internal/.ssh/config'):
            self.assertIsNotNone(exclusion(name))
        self.assertIsNone(exclusion('internal/credential/gopass/gopass.go', b'package gopass'))


class HarnessTests(unittest.TestCase):
    def test_config_options_leading_dash_against_real_cli(self):
        binary = Path(os.environ.get('SSHX', HERE.parents[1] / 'dist/smoke/bin/sshx')).resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            self.skipTest('set SSHX to a native executable for the real CLI config regression')
        with tempfile.TemporaryDirectory() as tmp:
            suite = Suite.__new__(Suite)
            suite.sshx = binary
            suite.env = isolated_env(Path(tmp).resolve())
            options = '-F /dev/null -o StrictHostKeyChecking=yes -p 8022'
            suite.set_config('options', options)
            self.assertEqual(json.loads(suite.cli('config', 'get', 'options').stdout), options)

    def test_forwarding_pins_load_in_real_cli_without_pub_comments(self):
        binary = Path(os.environ.get('SSHX', HERE.parents[1] / 'dist/smoke/bin/sshx')).resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            self.skipTest('set SSHX to a native executable for registry validation')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            suite = Suite.__new__(Suite)
            suite.sshx, suite.env = binary, isolated_env(root)
            pins = []
            for name in ('identity', 'bastion', 'target'):
                subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'fixture comment', '-f', str(root / name)], check=True)
                pins.append(canonical_host_key((root / (name + '.pub')).read_bytes()))
                self.assertEqual(len(pins[-1].split()), 2)
            registry = Path(suite.env['XDG_CONFIG_HOME']) / 'sshx/agent.json'
            registry.parent.mkdir(mode=0o700)
            registry.write_text(json.dumps({'version': 2, 'keys': [{
                'id': 'fixture', 'public_key': pins[0], 'enabled': True,
                'policy': 'destination-constrained', 'backend': 'gopass', 'reference': 'keys/fixture',
                'destinations': forwarding_policy(pins[1], pins[2])}]}))
            registry.chmod(0o600)
            # Starting the real agent validates the entire registry; listing and
            # this child never need private provider material or an SSH server.
            suite.cli('agent', 'run', '--', '/usr/bin/true')

    def endpoint_suite(self, port, bindings):
        suite = Suite.__new__(Suite)
        suite.port, suite.containers, suite.results = port, ['target', 'bastion'], []
        mapping = [{'NetworkSettings': {'Ports': {'22/tcp': bindings}}}]
        suite.docker = lambda *a: subprocess.CompletedProcess([], 0, stdout=json.dumps(mapping).encode(), stderr=b'')
        return suite

    def test_readiness_waits_for_real_tcp_banner(self):
        with socket.socket() as server:
            server.bind(('127.0.0.1', 0))
            server.listen(1)
            server.settimeout(3)
            port = server.getsockname()[1]
            def serve():
                with server.accept()[0] as connection:
                    connection.sendall(b'SSH-2.0-smoke-fixture\r\n')
            thread = threading.Thread(target=serve)
            thread.start()
            try:
                suite = self.endpoint_suite(port, [{'HostIp': '127.0.0.1', 'HostPort': str(port)}])
                with patch('builtins.print'):
                    suite.wait_endpoint(timeout=2)
                self.assertEqual(suite.results[0]['status'], 'PASS')
            finally:
                thread.join(timeout=3)
            self.assertFalse(thread.is_alive())

    def test_readiness_rejects_missing_or_public_bindings(self):
        for bindings in (None, [], [{'HostIp': '0.0.0.0', 'HostPort': '8022'}]):
            suite = self.endpoint_suite(8022, bindings)
            with self.assertRaisesRegex(AssertionError, 'not published exclusively'):
                suite.wait_endpoint(timeout=.01)
            self.assertEqual(suite.results, [])

    def test_readiness_connection_failure_is_not_a_pass(self):
        suite = self.endpoint_suite(8022, [{'HostIp': '127.0.0.1', 'HostPort': '8022'}])
        with patch('smoke.socket.create_connection', side_effect=ConnectionRefusedError('refused')):
            with self.assertRaisesRegex(AssertionError, 'unreachable'):
                suite.wait_endpoint(timeout=.01)
        self.assertEqual(suite.results, [])

    def test_environment_isolation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'SSH_AUTH_SOCK': '/personal/agent',
                'GOPASS_CONFIG': '/personal/gopass', 'GNUPGHOME': '/personal/gpg', 'GOPASS_DEBUG_LOG_SECRETS': '1'}):
            root = Path(tmp)
            env = isolated_env(root)
            for key in ('HOME', 'GNUPGHOME', 'GOPASS_CONFIG', 'GOPASS_HOMEDIR', 'PASSWORD_STORE_DIR',
                        'XDG_CONFIG_HOME', 'XDG_STATE_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_RUNTIME_DIR', 'TMPDIR'):
                self.assertTrue(Path(env[key]).is_relative_to(root), key)
            self.assertNotIn('SSH_AUTH_SOCK', env)
            self.assertNotIn('GOPASS_DEBUG_LOG_SECRETS', env)

    def test_controlling_terminal_and_status(self):
        script = 'import os,sys; f=open("/dev/tty"); print("PROMPT",flush=True); s=f.readline(); print("GOT="+s.strip(),flush=True); sys.exit(23)'
        code, out = terminal([sys.executable, '-c', script], os.environ.copy(), [(b'PROMPT', b'answer\n')], timeout=3)
        self.assertEqual(code, 23)
        self.assertIn(b'GOT=answer', out)

    def test_redirected_stream_keeps_controlling_terminal(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / 'input', Path(tmp) / 'output'
            data = bytes(range(256)) * 16
            source.write_bytes(data)
            script = 'import os,sys; f=open("/dev/tty"); print("TTY_OK",file=sys.stderr,flush=True); sys.stdout.buffer.write(sys.stdin.buffer.read())'
            code, out = terminal([sys.executable, '-c', script], os.environ.copy(), stdin=source, stdout=dest, timeout=3)
            self.assertEqual(code, 0)
            self.assertIn(b'TTY_OK', out)
            self.assertEqual(dest.read_bytes(), data)

    def test_failed_exec_is_contained(self):
        code, _ = terminal(['/nonexistent/sshx-smoke-command'], os.environ.copy(), timeout=3)
        self.assertEqual(code, 127)

    def test_terminal_deadline(self):
        with self.assertRaisesRegex(AssertionError, 'timed out'):
            terminal([sys.executable, '-c', 'import time; time.sleep(20)'], os.environ.copy(), timeout=.1)

    def test_cleanup_rejects_unowned_resources(self):
        with tempfile.TemporaryDirectory(prefix='sx-', dir='/tmp') as tmp:
            root = Path(tmp)
            (root / '.sshx-smoke-owner').write_text('a' * 12)
            doc = {'token': 'a' * 12, 'root': tmp, 'context': 'test', 'network': 'test', 'containers': ['other']}
            output = subprocess.CompletedProcess([], 0, stdout=json.dumps([{'Config': {'Labels': {LABEL: 'another-run'}}}]).encode(), stderr=b'')
            with patch('smoke.command', return_value=output) as cmd:
                with self.assertRaisesRegex(RuntimeError, 'ownership label mismatch'):
                    cleanup(doc)
                self.assertEqual(cmd.call_count, 1)

    def test_cleanup_rejects_forged_manifest(self):
        with tempfile.TemporaryDirectory(prefix='sx-', dir='/tmp') as tmp:
            doc = {'token': 'a' * 12, 'root': tmp}
            with self.assertRaises((RuntimeError, FileNotFoundError)):
                cleanup(doc)


if __name__ == '__main__':
    unittest.main()
