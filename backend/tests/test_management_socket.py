"""The optional way in to the console has to outlive an API that cannot start for a while, and a restart of its interface."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

UNITS = Path(__file__).resolve().parents[2] / 'deploy' / 'systemd'
SERVICE, SOCKET, API = 'secagent-riskops-vpn.service', 'secagent-riskops-vpn.socket', 'secagent-riskops.service'
EXAMPLE = 'management-interface.conf.example'
DEVICE = 'sys-subsystem-net-devices-wg0.device'
# With any of these towards the API, a failed start or a restart of the API also ends the forwarder.
STRONG = {'Requires', 'Requisite', 'BindsTo', 'PartOf', 'StopPropagatedFrom'}


def settings(name):
    pairs = (line.partition('=') for line in (UNITS / name).read_text().splitlines() if not line.startswith('#'))
    return [(key, value) for key, _, value in pairs if value or key and key[0] != '[']


def related(name, other):
    """The settings with which this unit names the other one."""
    return {key for key, value in settings(name) if other in value.split()}


@pytest.mark.parametrize('name', [SERVICE, SOCKET])
def test_the_way_in_does_not_require_the_api(name):
    assert not related(name, API) & STRONG


def test_the_api_is_still_started_and_started_first():
    assert related(SERVICE, API) == {'Wants', 'After'}


def test_the_forwarder_ends_with_its_socket():
    """Otherwise systemd refuses to open the socket again: the service behind it still runs."""
    assert related(SERVICE, SOCKET) == {'PartOf'}


def test_the_template_listens_on_loopback_only_and_waits_for_nothing():
    """It belongs to sockets.target. Even After=network.target makes a circle there, if NetworkManager is installed."""
    assert [value for key, value in settings(SOCKET) if key == 'ListenStream'] == ['127.0.0.1:18089']
    assert not {key for key, _ in settings(SOCKET)} & {'After', 'Wants', 'Requires', 'BindsTo'}


def test_the_example_names_one_interface_and_waits_for_no_service():
    assert settings(EXAMPLE) == [
        ('DefaultDependencies', 'no'), ('Conflicts', 'shutdown.target'), ('Before', 'shutdown.target'), ('StartLimitIntervalSec', '0'), ('ListenStream', ''), ('ListenStream', '10.0.0.1:8088'), ('BindToDevice', 'wg0'), ('FreeBind', 'true'),
        ('WantedBy', ''), ('WantedBy', DEVICE), ('UpheldBy', DEVICE)]


# ---- the same with the real systemd, in a folder of its own ------------------------------------------------------------
TOOLS = [shutil.which(name) for name in ('systemctl', 'systemd-analyze')]
SYSTEM = Path('/usr/lib/systemd/system')
real = pytest.mark.skipif(not all(TOOLS) or not (SYSTEM / 'sockets.target').exists(), reason='needs the programs and units of systemd')
INTERFACE = '[Unit]\nDescription=sets wg0 up\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n'


def installed(root, drop_in):
    """The files as an operator puts them in place, enabled by the real systemctl. Returns the links that it has made."""
    home = root / 'etc/systemd/system'
    (home / f'{SOCKET}.d').mkdir(parents=True)
    for name in (SERVICE, SOCKET):
        shutil.copy(UNITS / name, home / name)
    (home / API).write_text('[Service]\nExecStart=/bin/true\n')
    (home / 'lab-interface.service').write_text(INTERFACE)
    (home / f'{SOCKET}.d/10-interface.conf').write_text(drop_in)
    done = subprocess.run([TOOLS[0], f'--root={root}', 'enable', SOCKET, 'lab-interface.service'], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return {str(link.relative_to(home)) for link in home.rglob('*') if link.is_symlink()}


def circles(root):
    """What the first process of a starting host would leave out. Computed in a process of its own; nothing is started."""
    env = {**os.environ, 'LC_ALL': 'C', 'SYSTEMD_UNIT_PATH': f'{root}/etc/systemd/system:{SYSTEM}'}
    text = subprocess.run([TOOLS[1], 'verify', '--man=no', 'multi-user.target'], env=env, capture_output=True, text=True, timeout=60).stderr
    return 'ordering cycle' in text


@real
def test_only_the_interface_opens_the_socket(tmp_path):
    links = installed(tmp_path, (UNITS / EXAMPLE).read_text())
    links.discard(f'{DEVICE}.upholds/{SOCKET}')         # systemd makes this one from version 254 on
    assert links == {f'{DEVICE}.wants/{SOCKET}', 'multi-user.target.wants/lab-interface.service'}
    assert not circles(tmp_path)


@real
def test_waiting_for_the_service_of_the_interface_makes_a_circle(tmp_path):
    """The obvious settings, which the guide warns of. This also shows that the look above can see a circle."""
    text = '[Unit]\nAfter=lab-interface.service\n[Socket]\nListenStream=\nListenStream=10.0.0.1:8088\nBindToDevice=wg0\n'
    assert f'sockets.target.wants/{SOCKET}' in installed(tmp_path, text)
    assert circles(tmp_path)
