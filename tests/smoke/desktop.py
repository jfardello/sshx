"""Desktop routing for human-operated smoke checks; no UI automation."""
import json
from pathlib import Path
import shutil
import sys

DIALOG_PATH = '/usr/bin:/bin'
DIALOG_TOOLS = ('qarma', 'zenity', 'matedialog')


def desktop_routing(environ):
    """Keep display access while HOME and the agent runtime stay disposable."""
    result = {key: environ[key] for key in ('DISPLAY', 'DBUS_SESSION_BUS_ADDRESS') if environ.get(key)}
    authority = environ.get('XAUTHORITY')
    if not authority and result.get('DISPLAY') and environ.get('HOME'):
        default = Path(environ['HOME']) / '.Xauthority'
        if default.is_file():
            authority = str(default)
    if authority:
        # Helpers run with cwd=/ and a disposable HOME, so implicit/relative
        # Xauthority lookup must not be used. The cookie itself is never copied.
        result['XAUTHORITY'] = str(Path(authority).absolute())
    wayland = environ.get('WAYLAND_DISPLAY')
    if not wayland and environ.get('XDG_RUNTIME_DIR'):
        default = Path(environ['XDG_RUNTIME_DIR']) / 'wayland-0'
        if default.is_socket():
            wayland = str(default.absolute())
    if wayland:
        if not Path(wayland).is_absolute() and environ.get('XDG_RUNTIME_DIR'):
            wayland = str((Path(environ['XDG_RUNTIME_DIR']) / wayland).absolute())
        # libwayland accepts an absolute socket path independently of the
        # isolated XDG_RUNTIME_DIR used for sshx sockets and other fixture state.
        result['WAYLAND_DISPLAY'] = wayland
    return result


def validate_binary(description, role, system=None):
    system = system or sys.platform
    if system == 'darwin':
        if 'Mach-O' not in description or 'arm64' not in description:
            raise RuntimeError(role + ' must be a native macOS ARM64 executable')
    elif system == 'linux':
        if 'ELF' not in description:
            raise RuntimeError(role + ' must be a native Linux ELF executable')
    else:
        raise RuntimeError('smoke tests support Linux and macOS ARM64')


def dialog_backend(system=None):
    system = system or sys.platform
    if system == 'darwin':
        if not shutil.which('osascript', path=DIALOG_PATH):
            raise RuntimeError('macOS GUI checks require /usr/bin/osascript')
        return 'osascript'
    if system == 'linux':
        for tool in DIALOG_TOOLS:
            if shutil.which(tool, path=DIALOG_PATH):
                return tool
        raise RuntimeError('Linux GUI checks require qarma, zenity or matedialog in /usr/bin:/bin')
    raise RuntimeError('GUI checks support Linux and macOS ARM64')


def gui_backend(env, system=None):
    system = system or sys.platform
    if system == 'linux':
        if not env.get('DISPLAY') and not env.get('WAYLAND_DISPLAY'):
            raise RuntimeError('Linux GUI checks require a desktop DISPLAY or WAYLAND_DISPLAY; run make gui from a graphical terminal')
        if not env.get('DISPLAY') and not Path(env['WAYLAND_DISPLAY']).is_absolute():
            raise RuntimeError('relative WAYLAND_DISPLAY needs the original XDG_RUNTIME_DIR to locate the compositor socket')
    return dialog_backend(system)


def headless_denied(returncode, output, request_id):
    """Accept only an error without output or an exact protocol denial.

    Zenity can use exit 1 both for cancel and an unavailable display. Its adapter
    therefore may return a successful helper process containing approved:false.
    That is still fail-closed; an approval, stale ID or malformed reply is not.
    """
    if returncode == 1 and not output:
        return True
    if returncode != 0 or len(output) > 16 * 1024:
        return False
    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate field')
            result[key] = value
        return result
    try:
        response = json.loads(output, object_pairs_hook=unique_fields)
    except (ValueError, UnicodeError):
        return False
    return (type(response) is dict and set(response) == {'version', 'request_id', 'approved'}
            and type(response['version']) is int and response['version'] == 1
            and response['request_id'] == request_id and response['approved'] is False)
