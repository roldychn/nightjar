"""Exercise real shell and HTTP boundaries without changing a router or model."""
import json
import os
import subprocess
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import make_config

from nightjar.config import EgressConfig
from nightjar.egress import Egress
from nightjar.escalate import Investigator
from nightjar.linkwatch import collect
from nightjar.shell import Result

ROOT = Path(__file__).resolve().parents[1]


def test_actual_observer_output_survives_collector(tmp_path):
    # Read real loopback sysfs and /proc; then run the collector's actual shell
    # command against that snapshot. Only ping/nmcli are stubbed.
    env = dict(os.environ, NIGHTJAR_GUARD_ENV='/dev/null', NIGHTJAR_WATCH_IFACES='lo',
               NIGHTJAR_WATCH_LOG_DIR=str(tmp_path))
    out = subprocess.run(['sh', str(ROOT / 'router/nightjar-link-watch'), '--snapshot'],
                         env=env, capture_output=True, text=True, check=True)
    snapshot = tmp_path / "snapshot with ' quotes.tsv"
    snapshot.write_text(out.stdout)
    config = make_config(tmp_path)
    config = replace(config, router=replace(config.router, wan_iface='lo', lan_ifaces=()),
                     guard=replace(config.guard, link_watch_state=str(snapshot)))

    def remote(router, command, timeout):
        p = subprocess.run(['sh', '-c', command], capture_output=True, text=True, timeout=timeout)
        return Result(p.returncode, p.stdout, p.stderr)

    result = collect(config, remote, lambda *a: Result(0, '', ''))
    assert result['router']['boot_id']
    assert set(result['router']['links']) == {'lo'}
    assert 'tx_errors' in result['router']['links']['lo']


@pytest.mark.parametrize('accept_switch', [True, False])
def test_controller_204_and_readback(tmp_path, accept_switch):
    selected = ['primary']
    requests = []

    class Controller(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append(('GET', self.path))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({'now': selected[0]}).encode())

        def do_PUT(self):
            requests.append(('PUT', self.path))
            payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if accept_switch:
                selected[0] = payload['name']
            self.send_response(204)
            self.end_headers()

    server = ThreadingHTTPServer(('127.0.0.1', 0), Controller)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        config = make_config(tmp_path)
        config = replace(config, probe=replace(config.probe, throughput_every_rounds=1),
                         egress=EgressConfig(enabled=True,
                         controller=f'http://127.0.0.1:{server.server_port}', group='a/b',
                         fallback_node='backup', throughput_url='http://test/speed',
                         control_url='http://test/control', min_mbps=20))
        samples = []

        def speed(*args):
            samples.append(1)
            return 0 if len(samples) == 1 else 60

        message = Egress(config, speed=speed, code=lambda *a: '204',
                         settle_seconds=0).check_and_heal({})
        assert requests == [('GET', '/proxies/a%2Fb'), ('PUT', '/proxies/a%2Fb'),
                            ('GET', '/proxies/a%2Fb')]
        if accept_switch:
            assert message.startswith('INFO:') and len(samples) == 2
        else:
            assert 'did not confirm' in message and len(samples) == 1
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


def test_evidence_receipt_tracks_supplied_packet(tmp_path):
    prompts = []

    def complete(prompt):
        prompts.append(prompt)
        return json.dumps({'analysis': 'observed', 'owner': {'kind': 'none'}})

    investigator = Investigator(make_config(tmp_path), complete)
    first = investigator.investigate({'incident': {'id': 'case-123'}, 'timeline': []})
    second = investigator.investigate({'incident': {'id': 'case-456'}, 'timeline': []})
    assert 'case-123' in prompts[0]
    assert first['evidence_sha256'] != second['evidence_sha256']
    assert 'read_tools' not in first


@pytest.mark.parametrize('existing_checks', [False, True])
def test_real_installer_preserves_remote_checks_and_quotes_env(tmp_path, existing_checks):
    remote = tmp_path / 'remote'
    (remote / 'etc/nightjar').mkdir(parents=True)
    (remote / 'etc/init.d').mkdir()
    checks = remote / 'etc/nightjar/checks.sh'
    if existing_checks:
        checks.write_text('# operator-owned\n')
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    transport = bin_dir / 'ssh'
    transport.write_text('''#!/usr/bin/env python3
import os, sys, subprocess
from pathlib import Path
root = os.environ['TEST_REMOTE']
cmd = sys.argv[-1]
# Stand in only for the procd service manager; all install/file/source commands
# execute with real sh against this isolated remote tree.
if ' enable && ' in cmd:
    Path(root + '/state').write_text('ready')
    sys.exit(0)
if '/usr/bin/nightjar-guard facts' in cmd:
    sys.exit(0)
cmd = cmd.replace('/etc/', root + '/etc/').replace('/usr/bin/', root + '/usr/bin/')
cmd = cmd.replace('mkdir -p /usr/bin', 'mkdir -p ' + root + '/usr/bin')
p = subprocess.run(['sh', '-c', cmd])
sys.exit(p.returncode)
''')
    transport.chmod(0o755)
    value = "/mnt/operator's disk/$(false)"
    env = dict(os.environ, PATH=str(bin_dir) + ':' + os.environ['PATH'], TEST_REMOTE=str(remote),
               NIGHTJAR_GUARD_DISK=value, NIGHTJAR_WATCH_STATE=str(remote / 'state'),
               NIGHTJAR_GUARD_ENV='/dev/null')
    result = subprocess.run(['sh', str(ROOT / 'router/install.sh'), 'test-router', 'myprobe'],
                            env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    if existing_checks:
        assert checks.read_text() == '# operator-owned\n'
    else:
        assert checks.read_text() == (ROOT / 'router/checks.example.sh').read_text()
    env_file = remote / 'etc/nightjar/env.sh'
    loaded = subprocess.run(['sh', '-ec', '. "$1"; printf "%s\\n" "$NIGHTJAR_GUARD_DISK" "$NIGHTJAR_LAN_IFACES"',
                             'sh', str(env_file)], capture_output=True, text=True, check=True)
    assert loaded.stdout.splitlines() == [value, 'eth1 eth2']
    assert env_file.stat().st_mode & 0o777 == 0o600
    # Run the exact printed cron recipe twice, retaining unrelated jobs.
    cron = tmp_path / 'crontab'
    cron.write_text('0 1 * * * unrelated-job\n')
    stub = bin_dir / 'crontab'
    stub.write_text('#!/bin/sh\nif [ "$1" = -l ]; then cat "$TEST_CRON"; else cat > "$TEST_CRON.new"; mv "$TEST_CRON.new" "$TEST_CRON"; fi\n')
    stub.chmod(0o755)
    recipe = result.stdout.split('install the scan with:\n')[1]
    for _ in range(2):
        subprocess.run(['sh', '-ec', recipe], env=dict(env, TEST_CRON=str(cron)), check=True)
    lines = cron.read_text().splitlines()
    assert len(lines) == 2 and lines[0] == '0 1 * * * unrelated-job'
    assert '/usr/bin/nightjar-guard scan' in lines[1]
