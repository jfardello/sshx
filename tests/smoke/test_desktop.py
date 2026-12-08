"""Routing/preflight checks; no synthetic result is native GUI usability evidence."""
import os
import json
import socket
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from desktop import DIALOG_PATH, desktop_routing, gui_backend, headless_denied, validate_binary
from smoke import isolated_env


class DesktopTests(unittest.TestCase):
    def test_x11_authority_survives_disposable_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            original = base / 'login-home'
            original.mkdir()
            cookie = original / '.Xauthority'
            cookie.write_bytes(b'synthetic-display-cookie')
            root = base / 'fixture'
            root.mkdir()
            with patch.dict(os.environ, {'HOME': str(original), 'DISPLAY': ':99'}, clear=True):
                before = dict(os.environ)
                env = isolated_env(root)
                self.assertEqual(env['XAUTHORITY'], str(cookie))
                self.assertNotEqual(env['HOME'], str(original))
                self.assertEqual(dict(os.environ), before)
            self.assertEqual(cookie.read_bytes(), b'synthetic-display-cookie')
            self.assertFalse((Path(env['HOME']) / '.Xauthority').exists())

    def test_wayland_socket_survives_disposable_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            runtime = root / 'login-runtime'
            runtime.mkdir()
            fixture = root / 'fixture'
            fixture.mkdir()
            with patch.dict(os.environ, {'WAYLAND_DISPLAY': 'wayland-7', 'XDG_RUNTIME_DIR': str(runtime)}, clear=True):
                env = isolated_env(fixture)
            self.assertEqual(env['WAYLAND_DISPLAY'], str(runtime / 'wayland-7'))
            self.assertNotEqual(env['XDG_RUNTIME_DIR'], str(runtime))

    def test_default_wayland_socket_survives_disposable_runtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp).resolve()
            with socket.socket(socket.AF_UNIX) as compositor:
                compositor.bind(str(runtime / 'wayland-0'))
                route = desktop_routing({'XDG_RUNTIME_DIR': str(runtime)})
                self.assertEqual(route['WAYLAND_DISPLAY'], str(runtime / 'wayland-0'))

    def test_explicit_wayland_and_xauthority_paths(self):
        route = desktop_routing({'WAYLAND_DISPLAY': '/run/user/1000/wayland-1',
                                 'XDG_RUNTIME_DIR': '/another-runtime', 'XAUTHORITY': 'relative-cookie'})
        self.assertEqual(route['WAYLAND_DISPLAY'], '/run/user/1000/wayland-1')
        self.assertEqual(route['XAUTHORITY'], str(Path('relative-cookie').absolute()))

    def test_headless_environment_does_not_inherit_display_routes(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
                'DISPLAY': ':1', 'WAYLAND_DISPLAY': 'wayland-0', 'XAUTHORITY': '/personal/cookie',
                'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/personal/bus', 'XDG_RUNTIME_DIR': '/personal/runtime'}):
            before = dict(os.environ)
            env = isolated_env(Path(tmp).resolve(), graphical=False)
            for key in ('DISPLAY', 'WAYLAND_DISPLAY', 'XAUTHORITY', 'DBUS_SESSION_BUS_ADDRESS'):
                self.assertNotIn(key, env)
            self.assertNotEqual(env['XDG_RUNTIME_DIR'], '/personal/runtime')
            self.assertEqual(dict(os.environ), before)

    def test_linux_gui_accepts_x11_and_wayland(self):
        def locate(tool, path):
            self.assertEqual(path, DIALOG_PATH)
            return '/usr/bin/zenity' if tool == 'zenity' else None
        with patch('desktop.shutil.which', side_effect=locate):
            self.assertEqual(gui_backend({'DISPLAY': ':99'}, 'linux'), 'zenity')
            self.assertEqual(gui_backend({'WAYLAND_DISPLAY': '/run/user/1000/wayland-0'}, 'linux'), 'zenity')

    def test_linux_gui_rejects_missing_display_or_dependency(self):
        with self.assertRaisesRegex(RuntimeError, 'DISPLAY or WAYLAND_DISPLAY'):
            gui_backend({}, 'linux')
        with self.assertRaisesRegex(RuntimeError, 'original XDG_RUNTIME_DIR'):
            gui_backend({'WAYLAND_DISPLAY': 'wayland-0'}, 'linux')
        with patch('desktop.shutil.which', return_value=None):
            with self.assertRaisesRegex(RuntimeError, 'qarma, zenity or matedialog'):
                gui_backend({'DISPLAY': ':99'}, 'linux')

    def test_mac_gui_does_not_require_x11_variables(self):
        with patch('desktop.shutil.which', return_value='/usr/bin/osascript'):
            self.assertEqual(gui_backend({}, 'darwin'), 'osascript')

    def test_headless_accepts_only_failure_or_exact_denial(self):
        request_id = 'a' * 64
        denial = {'version': 1, 'request_id': request_id, 'approved': False}
        self.assertTrue(headless_denied(1, b'', request_id))
        self.assertTrue(headless_denied(0, json.dumps(denial).encode(), request_id))
        invalid = [b'', b'not JSON', b'[]',
                   json.dumps(dict(denial, approved=True)).encode(),
                   json.dumps(dict(denial, approved=0)).encode(),
                   json.dumps(dict(denial, version=True)).encode(),
                   json.dumps(dict(denial, request_id='b' * 64)).encode(),
                   json.dumps(dict(denial, passphrase='')).encode(),
                   ('{"version":1,"request_id":"' + request_id + '","approved":true,"approved":false}').encode()]
        for output in invalid:
            self.assertFalse(headless_denied(0, output, request_id), output)
        self.assertFalse(headless_denied(1, json.dumps(denial).encode(), request_id))

    def test_native_binary_checks_are_platform_specific(self):
        validate_binary('ELF 64-bit LSB executable, x86-64', 'HELPER', 'linux')
        validate_binary('Mach-O 64-bit executable arm64', 'HELPER', 'darwin')
        with self.assertRaisesRegex(RuntimeError, 'Linux ELF'):
            validate_binary('Mach-O 64-bit executable arm64', 'HELPER', 'linux')
        with self.assertRaisesRegex(RuntimeError, 'macOS ARM64'):
            validate_binary('ELF 64-bit LSB executable, x86-64', 'HELPER', 'darwin')


if __name__ == '__main__':
    unittest.main()
