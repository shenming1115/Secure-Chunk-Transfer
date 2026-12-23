#!/usr/bin/env python3
"""DC-local public-key export, pinned NATS copy, and explicit MTU route setup.

This module never runs SSH or reads private keys. Real operations are operator-run.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from linux_bootstrap import BootstrapError, absolute, atomic, no_symlinks, public_key, require_same


FIELDS = {'public_key_fingerprint', 'public_key_out', 'nats_source', 'nats_version',
          'nats_sha256', 'r1_workdir', 'dc_ip', 'dc_user', 'dc_ssh_port',
          'r1_receiver_port', 'hosts_file', 'mtu_min', 'mtu_margin', 'probe_log'}
ROUTES = Path('/etc/capstone-demo/mtu-routes.json')
UNIT = Path('/etc/systemd/system/capstone-demo-mtu-routes.service')
HELPER = Path('/usr/local/libexec/capstone-demo-mtu-routes.py')

# Installed root-owned standalone unit helper, not a reference to user-writable
# checkout code. It never executes a shell and accepts only the fixed route file.
ROUTE_HELPER = '''#!/usr/bin/python3
import ipaddress, json, os, pathlib, re, stat, subprocess
p=pathlib.Path('/etc/capstone-demo/mtu-routes.json')
for q in [*p.parents,p]:
    s=q.lstat()
    if stat.S_ISLNK(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise SystemExit('untrusted route file or parent')
d=json.loads(p.read_text())
if set(d) != {'version','routes'} or d['version'] != 1 or not isinstance(d['routes'],list):
    raise SystemExit('invalid route schema')
seen=set()
for r in d['routes']:
    if set(r) != {'host','dev','src','via','mtu','advmss'} or r['host'] in seen:
        raise SystemExit('invalid or duplicate route')
    seen.add(r['host'])
    for k in ('host','src'):
        if str(ipaddress.IPv4Address(r[k])) != r[k]: raise SystemExit('invalid address')
    if r['via'] is not None and str(ipaddress.IPv4Address(r['via'])) != r['via']:
        raise SystemExit('invalid gateway')
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,32}',r['dev']): raise SystemExit('invalid interface')
    if type(r['mtu']) is not int or not 576<=r['mtu']<=9000 or r['advmss']!=r['mtu']-40:
        raise SystemExit('invalid MTU')
    via=['via',r['via']] if r['via'] is not None else []
    subprocess.run(['/usr/sbin/ip','route','replace',r['host']+'/32',*via,'dev',r['dev'],
       'src',r['src'],'mtu','lock',str(r['mtu']),'advmss',str(r['advmss'])],check=True)
'''.encode()
UNIT_BYTES = ('''# Managed by capstone-demo bootstrap; do not edit.
[Unit]
Description=Capstone demo MTU routes
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/libexec/capstone-demo-mtu-routes.py
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
''').encode()


def load_config(path):
    no_symlinks(path)
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict) or set(data) != FIELDS:
        raise BootstrapError('DC configuration fields do not match schema')
    for key in ('public_key_out', 'nats_source', 'r1_workdir', 'hosts_file', 'probe_log'):
        absolute(data[key])
    if data['probe_log'] != '/var/log/capstone-demo-mtu-probes.jsonl':
        raise BootstrapError('probe_log must be the dedicated fixed public-evidence log path')
    if str(ipaddress.IPv4Address(data['dc_ip'])) != data['dc_ip']:
        raise BootstrapError('invalid DC IPv4 address')
    if not isinstance(data['dc_user'], str) or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}', data['dc_user']):
        raise BootstrapError('invalid DC account')
    for key in ('dc_ssh_port', 'r1_receiver_port'):
        if type(data[key]) is not int or not 1 <= data[key] <= 65535:
            raise BootstrapError('invalid DC port')
    if not isinstance(data['public_key_fingerprint'], str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', data['public_key_fingerprint']):
        raise BootstrapError('select one dedicated ssh-agent public-key fingerprint in configuration')
    if not isinstance(data['nats_sha256'], str) or not re.fullmatch(r'[a-f0-9]{64}', data['nats_sha256']):
        raise BootstrapError('a complete lowercase NATS SHA-256 pin is required')
    if not isinstance(data['nats_version'], str) or not re.fullmatch(r'\d+\.\d+\.\d+', data['nats_version']):
        raise BootstrapError('invalid NATS version pin')
    if type(data['mtu_min']) is not int or not 576 <= data['mtu_min'] <= 1500:
        raise BootstrapError('mtu_min must be 576..1500')
    if type(data['mtu_margin']) is not int or not 0 <= data['mtu_margin'] <= 128:
        raise BootstrapError('mtu_margin must be 0..128')
    return data


def run(argv, permitted=(0,), timeout=40):
    result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout, check=False)
    if result.returncode not in permitted:
        raise BootstrapError(f'{argv[0]} failed ({result.returncode}): {result.stderr[-1500:]}')
    return result


def r1_row(config):
    return {'id': 'r1', 'os': 'linux', 'ssh_host': config['dc_ip'],
            'ssh_port': config['dc_ssh_port'], 'ssh_user': config['dc_user'],
            'receiver_listen': '127.0.0.1:' + str(config['r1_receiver_port']),
            'public_url': 'http://127.0.0.1:' + str(config['r1_receiver_port']),
            'workdir': config['r1_workdir']}


def merged_hosts(path, row):
    """Atomic caller preserves existing rows but never overwrites a different r1."""
    no_symlinks(path)
    if path.exists():
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or set(data) != {'hosts'} or not isinstance(data['hosts'], list):
            raise BootstrapError('existing hosts.json schema differs')
    else:
        data = {'hosts': []}
    ids = [item.get('id') for item in data['hosts'] if isinstance(item, dict)]
    if len(ids) != len(data['hosts']) or len(set(ids)) != len(ids) or any(value not in {'r1', 'r2', 'r3'} for value in ids):
        raise BootstrapError('existing hosts.json has invalid/duplicate ids')
    existing = next((item for item in data['hosts'] if item['id'] == 'r1'), None)
    if existing is not None and existing != row:
        raise BootstrapError('existing r1 differs; hosts.json was not overwritten')
    if existing is None:
        data['hosts'].insert(0, row)
    return (json.dumps(data, indent=2, ensure_ascii=True) + '\n').encode()


def initialize(config):
    import pwd
    account = pwd.getpwnam(config['dc_user'])
    if os.geteuid() != account.pw_uid:
        raise BootstrapError('run init as dc_user with its own dedicated ssh-agent; do not use sudo')
    for key in ('public_key_out', 'nats_source', 'r1_workdir', 'hosts_file'):
        no_symlinks(config[key])
    source = Path(config['nats_source'])
    if not source.is_file() or hashlib.sha256(source.read_bytes()).hexdigest() != config['nats_sha256']:
        raise BootstrapError('NATS binary SHA-256 mismatch; not executed or copied')
    version = run([str(source), '--version']).stdout.strip()
    if re.fullmatch(r'nats-server: v' + re.escape(config['nats_version']), version) is None:
        raise BootstrapError('NATS version mismatch')
    agent = run(['ssh-add', '-L'])  # Public keys only; no private key access.
    keys = [public_key(line) for line in agent.stdout.splitlines() if line.strip()]
    selected = [row for row in keys if row['fingerprint'] == config['public_key_fingerprint']]
    if len(selected) != 1:
        raise BootstrapError('dedicated public fingerprint must identify exactly one loaded ssh-agent key')
    pub = (selected[0]['public_key'] + '\n').encode()
    destination = Path(config['r1_workdir'])
    if destination.exists() and (not destination.is_dir() or destination.stat().st_uid != account.pw_uid or stat.S_IMODE(destination.stat().st_mode) != 0o700):
        raise BootstrapError('existing r1 workdir owner/mode differs')
    if not destination.parent.is_dir():
        raise BootstrapError('r1 workdir parent must already exist')
    for path in (Path(config['public_key_out']).parent, Path(config['hosts_file']).parent):
        if not path.is_dir():
            raise BootstrapError('output parents must already exist')
    binary = destination / 'nats-server'
    require_same(binary, source.read_bytes())
    require_same(Path(config['public_key_out']), pub)
    hosts = Path(config['hosts_file'])
    expected_hosts = merged_hosts(hosts, r1_row(config))
    # One cooperative enrollment lock prevents concurrent lost updates.
    lock = hosts.with_name(hosts.name + '.enroll-lock')
    no_symlinks(lock)
    lock_fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        if merged_hosts(hosts, r1_row(config)) != expected_hosts:
            raise BootstrapError('hosts.json changed during init')
        if not destination.exists():
            destination.mkdir(mode=0o700)
        if not binary.exists():
            atomic(binary, source.read_bytes(), 0o700)
        if not Path(config['public_key_out']).exists():
            atomic(config['public_key_out'], pub, 0o644)
        if not hosts.exists() or hosts.read_bytes() != expected_hosts:
            atomic(hosts, expected_hosts)
    finally:
        os.close(lock_fd)
        lock.unlink()
    print('DC init complete: selected public key exported, pinned NATS copied, r1 recorded; no SSH performed')


def ping_probe(host, size):
    result = run(['ping', '-4', '-n', '-M', 'do', '-s', str(size - 28), '-c', '2', '-W', '1', host], permitted=(0, 1, 2), timeout=8)
    output = result.stdout + result.stderr
    feedback = bool(re.search(r'frag needed|message too long|mtu[ =]', output, re.I))
    return {'mtu': size, 'ok': result.returncode == 0, 'feedback': feedback,
            'returncode': result.returncode, 'output': output[-4000:]}


def discover_mtu(host, minimum, maximum, margin, probe=ping_probe):
    """Only repeated silent large-DF failures plus stable small success route.

    ICMP-filtered hosts and explicit PMTU feedback are not claimed as blackholes.
    The evidence proves this DF/ICMP probe pattern, not application-level failure.
    """
    samples = []
    def attempt(size):
        result = probe(host, size)
        samples.append(result)
        return result
    low = attempt(minimum)
    if not low['ok']:
        return {'classification': 'INCONCLUSIVE_BASELINE_FAILED', 'route_mtu': None, 'samples': samples}
    high = attempt(maximum)
    if high['ok']:
        return {'classification': 'NO_BLACKHOLE_OBSERVED', 'route_mtu': None, 'samples': samples}
    repeated = attempt(maximum)
    if high['feedback'] or repeated['feedback']:
        return {'classification': 'EXPLICIT_PMTU_FEEDBACK', 'route_mtu': None, 'samples': samples}
    if repeated['ok']:
        return {'classification': 'INCONCLUSIVE_UNSTABLE_PROBE', 'route_mtu': None, 'samples': samples}
    lower, upper = minimum, maximum - 1
    while lower < upper:
        mid = (lower + upper + 1) // 2
        if attempt(mid)['ok']:
            lower = mid
        else:
            upper = mid - 1
    if not attempt(lower)['ok'] or not attempt(minimum)['ok']:
        return {'classification': 'INCONCLUSIVE_UNSTABLE_PROBE', 'route_mtu': None, 'samples': samples}
    route_mtu = max(576, lower - margin)
    return {'classification': 'SILENT_DF_BLACKHOLE_OBSERVED', 'max_successful_mtu': lower,
            'route_mtu': route_mtu, 'samples': samples}


def check_managed_root(path, directory=False):
    no_symlinks(path)
    if path.exists():
        info = path.stat()
        if info.st_uid != 0 or info.st_mode & 0o022 or (directory and not path.is_dir()):
            raise BootstrapError('untrusted root-owned managed path: ' + str(path))


def route_document(existing, row):
    if not isinstance(existing, dict) or set(existing) != {'version', 'routes'} or existing['version'] != 1 or not isinstance(existing['routes'], list):
        raise BootstrapError('existing managed route schema differs')
    ids = [item.get('host') for item in existing['routes'] if isinstance(item, dict)]
    if len(ids) != len(existing['routes']) or len(set(ids)) != len(ids):
        raise BootstrapError('duplicate/invalid managed routes')
    for item in [*existing['routes'], row]:
        if set(item) != {'host', 'dev', 'src', 'via', 'mtu', 'advmss'}:
            raise BootstrapError('managed route fields differ')
        for key in ('host', 'src'):
            if str(ipaddress.IPv4Address(item[key])) != item[key]:
                raise BootstrapError('invalid managed route address')
        if item['via'] is not None and str(ipaddress.IPv4Address(item['via'])) != item['via']:
            raise BootstrapError('invalid managed gateway')
        if not isinstance(item['dev'], str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,32}', item['dev']):
            raise BootstrapError('invalid managed interface')
        if type(item['mtu']) is not int or not 576 <= item['mtu'] <= 9000 or type(item['advmss']) is not int or item['advmss'] != item['mtu'] - 40:
            raise BootstrapError('invalid managed MTU')
    prior = next((item for item in existing['routes'] if item['host'] == row['host']), None)
    if prior is not None and prior != row:
        raise BootstrapError('existing target route differs; manual review required')
    result = json.loads(json.dumps(existing))
    if prior is None:
        result['routes'].append(row)
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def write_probe_log(path, record):
    path = absolute(path)
    no_symlinks(path)
    if not path.parent.is_dir():
        raise BootstrapError('probe log parent is missing')
    check_managed_root(path)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(record, sort_keys=True) + '\n').encode())
        os.fsync(fd)
    finally:
        os.close(fd)


def mtu(config, target_path):
    if os.geteuid() != 0:
        raise BootstrapError('MTU route setup is a DC-local root operation; enroll must arrange explicit local privilege')
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    no_symlinks(target_path)
    target = json.loads(Path(target_path).read_text())
    if not isinstance(target, dict) or set(target) != {'host'} or str(ipaddress.IPv4Address(target['host'])) != target['host']:
        raise BootstrapError('target configuration must contain only canonical IPv4 host')
    host = target['host']
    for name in ('ping', 'ip', 'systemctl'):
        if shutil.which(name) is None:
            raise BootstrapError('missing dependency: ' + name)
    route_info = json.loads(run(['ip', '-j', 'route', 'get', host]).stdout)
    if not isinstance(route_info, list) or len(route_info) != 1:
        raise BootstrapError('ambiguous target route')
    route = route_info[0]
    if route.get('type', 'unicast') != 'unicast' or route.get('table', 'main') not in ('main', 254) or route.get('flags') or 'multipath' in route or 'nhid' in route:
        raise BootstrapError('unsupported policy/multipath/onlink route; manual MTU review required')
    dev, src = route.get('dev'), route.get('prefsrc', route.get('src'))
    gateway = route.get('gateway')
    if not isinstance(dev, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,32}', dev) or not src or str(ipaddress.IPv4Address(src)) != src:
        raise BootstrapError('cannot identify safe output interface and source')
    if src != config['dc_ip']:
        raise BootstrapError('route source differs from configured DC firewall allowlist address; no probe or route change performed')
    if gateway is not None and str(ipaddress.IPv4Address(gateway)) != gateway:
        raise BootstrapError('invalid route gateway')
    link = json.loads(run(['ip', '-j', 'link', 'show', 'dev', dev]).stdout)
    maximum = link[0]['mtu']
    if type(maximum) is not int or not config['mtu_min'] <= maximum <= 9000:
        raise BootstrapError('unsupported interface MTU')
    for path in (ROUTES.parent, ROUTES, UNIT, HELPER, HELPER.parent):
        check_managed_root(path, path in (ROUTES.parent, HELPER.parent))
    require_same(UNIT, UNIT_BYTES)
    require_same(HELPER, ROUTE_HELPER)
    previous = json.loads(ROUTES.read_text()) if ROUTES.exists() else {'version': 1, 'routes': []}
    if not isinstance(previous, dict) or set(previous) != {'version', 'routes'} or previous['version'] != 1:
        raise BootstrapError('existing route configuration is unmanaged or incompatible')
    for item in previous.get('routes', []):
        route_document(previous, item)
    # Existing explicit host routes are never replaced without proof that this
    # tool already owns the exact row. The kernel-generated default route is OK.
    explicit = json.loads(run(['ip', '-j', 'route', 'show', 'exact', host + '/32']).stdout)
    if explicit and not any(row.get('host') == host for row in previous['routes']):
        raise BootstrapError('existing unmanaged host route; manual review required')
    result = discover_mtu(host, config['mtu_min'], maximum, config['mtu_margin'])
    record = dict(result, host=host, dev=dev, src=src, via=gateway, utc=dt.datetime.now(dt.timezone.utc).isoformat())
    write_probe_log(config['probe_log'], record)
    if result['route_mtu'] is None:
        print(json.dumps(record, sort_keys=True))
        if result['classification'].startswith('INCONCLUSIVE'):
            raise BootstrapError('MTU probing inconclusive; no route or system unit changed')
        return
    row = {'host': host, 'dev': dev, 'src': src, 'via': gateway, 'mtu': result['route_mtu'], 'advmss': result['route_mtu'] - 40}
    updated = route_document(previous, row)
    # Serialize changes across enrollments; re-read under the lock.
    lock_path = Path('/run/capstone-demo-mtu-routes.lock')
    no_symlinks(lock_path)
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        current = json.loads(ROUTES.read_text()) if ROUTES.exists() else {'version': 1, 'routes': []}
        if current != previous:
            raise BootstrapError('route configuration changed during probe; retry after review')
        ROUTES.parent.mkdir(mode=0o700, exist_ok=True)
        HELPER.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        if not HELPER.exists():
            atomic(HELPER, ROUTE_HELPER, 0o755)
        if not UNIT.exists():
            atomic(UNIT, UNIT_BYTES, 0o644)
        atomic(ROUTES, updated)
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'enable', 'capstone-demo-mtu-routes.service'])
        run(['systemctl', 'restart', 'capstone-demo-mtu-routes.service'])
    finally:
        os.close(fd)
        lock_path.unlink()
    print(json.dumps(dict(record, installed_route=row), sort_keys=True))


def describe(action):
    if action == 'init':
        return ['READ ssh-agent public list only; require exact selected fingerprint',
                'VERIFY pinned NATS SHA before executing --version; verify version',
                'ENSURE current-account 0700 r1 workdir; export .pub; copy pinned NATS',
                'ATOMICALLY add matching r1 to partial hosts.json; preserve other rows; reject conflicts']
    return ['READ target IPv4, route interface/source and interface MTU',
            'PROBE DF ping baseline, large-packet silence twice, binary-search maximum and stable baseline',
            'LOG every public probe result; inconclusive/explicit PMTU feedback does not install a route',
            'ONLY confirmed silent DF pattern: subtract margin; add exact /32 mtu-lock/advmss route',
            'ENSURE one root-owned standalone helper/config/systemd unit; reject unmanaged/different files']


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('init', 'mtu'))
    parser.add_argument('--config', required=True)
    parser.add_argument('--target-config')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        if args.action == 'mtu' and not args.target_config:
            raise BootstrapError('mtu requires --target-config FILE')
        if args.action == 'init' and args.target_config:
            raise BootstrapError('init does not take --target-config')
        if args.target_config:
            no_symlinks(args.target_config)
            target = json.loads(Path(args.target_config).read_text())
            if set(target) != {'host'} or str(ipaddress.IPv4Address(target['host'])) != target['host']:
                raise BootstrapError('target configuration must contain only canonical IPv4 host')
        if args.dry_run:
            for step in describe(args.action):
                print('DRY-RUN ' + step)
            print('DRY-RUN no ssh-agent access, no keys read, no network commands, no mutations')
        elif args.action == 'init':
            initialize(config)
        else:
            mtu(config, args.target_config)
        return 0
    except (BootstrapError, ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        print('DC BOOTSTRAP STOP: ' + str(exc), file=sys.stderr)
        return 20


if __name__ == '__main__':
    raise SystemExit(main())
