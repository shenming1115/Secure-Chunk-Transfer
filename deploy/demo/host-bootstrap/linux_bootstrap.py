#!/usr/bin/env python3
"""Operator-run local bootstrap. Importing this module has no side effects.

No password or private-key material is read, persisted, or passed to commands.
Dry-run only parses the supplied public configuration and prints an ordered plan.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile


class BootstrapError(RuntimeError):
    pass


STATE = Path('/var/lib/capstone-demo-bootstrap/linux-state.json')
DROPIN = Path('/etc/ssh/sshd_config.d/60-capstone-demo.conf')
REQUIRED = {'id', 'host', 'dc_ip', 'ssh_port', 'receiver_port', 'user', 'workdir',
            'authorized_public_key_files', 'allow_root_public_key', 'enrollment_verified'}


def absolute(value):
    if not isinstance(value, str) or not value.startswith('/') or re.search(r'[\x00-\x20\x7f]', value):
        raise BootstrapError('expected an absolute Linux path without whitespace/control characters')
    canonical = PurePosixPath(value)
    if '..' in canonical.parts or str(canonical) != value.rstrip('/') or value == '/':
        raise BootstrapError('noncanonical or root path rejected')
    return Path(value)


def no_symlinks(path):
    path = Path(path)
    for parent in [*reversed(path.parents), path]:
        if parent.is_symlink():
            raise BootstrapError(f'symlink path rejected: {parent}')


def load_config(path):
    path = Path(path)
    no_symlinks(path)
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or set(data) != REQUIRED:
        raise BootstrapError('Linux configuration fields do not match schema')
    if data['id'] != 'r2':
        raise BootstrapError('Linux Receiver registration id must be r2')
    for key in ('host', 'dc_ip'):
        address = ipaddress.IPv4Address(data[key])
        if str(address) != data[key] or address.is_multicast or address.is_loopback or address.is_unspecified or int(address) == 0xffffffff:
            raise BootstrapError(f'invalid {key}')
    for key in ('ssh_port', 'receiver_port'):
        if type(data[key]) is not int or not 1 <= data[key] <= 65535:
            raise BootstrapError(f'invalid {key}')
    if data['ssh_port'] == data['receiver_port']:
        raise BootstrapError('SSH and Receiver ports must differ')
    if not isinstance(data['user'], str) or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}', data['user']) or data['user'] == 'root':
        raise BootstrapError('a dedicated non-root account is required')
    if len(absolute(data['workdir']).parts) < 4:
        raise BootstrapError('workdir must be a dedicated directory at least three components below root')
    paths = data['authorized_public_key_files']
    if not isinstance(paths, list) or not paths or len(paths) > 16 or len(set(paths)) != len(paths):
        raise BootstrapError('one to sixteen distinct public-key files are required')
    for value in paths:
        if absolute(value).suffix != '.pub':
            raise BootstrapError('authorized key inputs must have the .pub extension')
    if any(type(data[key]) is not bool for key in ('allow_root_public_key', 'enrollment_verified')):
        raise BootstrapError('policy flags must be booleans')
    return data


def public_key(line):
    fields = line.strip().split()
    if len(fields) < 2 or fields[0] not in {'ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'}:
        raise BootstrapError('unsupported public-key line; options/private material are rejected')
    try:
        raw = base64.b64decode(fields[1], validate=True)
        length = int.from_bytes(raw[:4], 'big')
        if raw[4:4 + length].decode('ascii') != fields[0] or len(raw) < length + 8:
            raise ValueError('key type mismatch')
    except (ValueError, UnicodeError) as exc:
        raise BootstrapError('invalid public-key encoding') from exc
    return {'public_key': ' '.join(fields[:2]),
            'fingerprint': 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')}


def run(argv, permitted=(0,)):
    result = subprocess.run(argv, text=True, capture_output=True, check=False, timeout=40)
    if result.returncode not in permitted:
        raise BootstrapError(f'{argv[0]} failed ({result.returncode}): {result.stderr[-1500:]}')
    return result


def atomic(path, content, mode=0o600):
    path = Path(path)
    no_symlinks(path)
    fd, name = tempfile.mkstemp(prefix='.capdemo-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def require_same(path, expected):
    no_symlinks(path)
    if path.exists() and (not path.is_file() or path.read_bytes() != expected):
        raise BootstrapError(f'existing different content; manual review required: {path}')


def config_bytes(ports, lockdown, root_public):
    rows = ['# Managed by capstone-demo bootstrap; do not edit.']
    rows.extend('Port ' + str(port) for port in sorted(set(ports)))
    rows.append('PubkeyAuthentication yes')
    if lockdown:
        rows += ['PasswordAuthentication no', 'KbdInteractiveAuthentication no',
                 'PermitRootLogin ' + ('prohibit-password' if root_public else 'no')]
    return ('\n'.join(rows) + '\n').encode()


def effective_ports(text):
    return sorted({int(line.split()[1]) for line in text.splitlines() if line.startswith('port ')})


def ufw_rules(text):
    """Use exact reconstructible allow rules, never mutable UFW rule numbers."""
    rows = []
    for line in text.splitlines():
        if not line.startswith('ufw '):
            continue
        import shlex
        tokens = shlex.split(line)
        if tokens[:2] != ['ufw', 'allow']:
            continue
        rows.append(tokens[1:])
    return rows


def broad_rules(rules, config):
    """Select only broad inbound allows for our Receiver or previous SSH ports.

    App profiles/any-port allows can also expose our ports, but are deliberately
    not deleted by guesswork: preflight rejects them for operator review.
    """
    targets = set(config['old_ports']) - {config['ssh_port']}
    targets.add(config['receiver_port'])
    selected = []
    for rule in rules:
        if len(rule) == 2 and re.fullmatch(r'\d+(?:/tcp)?', rule[1]):
            if int(rule[1].split('/')[0]) in targets:
                selected.append(rule)
        elif rule[:4] == ['allow', 'proto', 'tcp', 'from'] and len(rule) == 9 and rule[5:9] == ['to', 'any', 'port', str(config['receiver_port'])]:
            if rule[4] == 'any':
                selected.append(rule)
        elif rule in (['allow', 'OpenSSH'], ['allow', 'ssh']):
            if 22 in targets:
                selected.append(rule)
        elif rule[:2] == ['allow', 'out']:
            continue
        elif len(rule) == 2 and not re.fullmatch(r'\d+(?:/udp)?', rule[1]):
            raise BootstrapError('unrecognized broad UFW application/range allow; review manually before lockdown')
        elif len(rule) > 2:
            if 'port' not in rule:
                raise BootstrapError('UFW allow without a bounded destination port requires manual review')
            value = rule[rule.index('port') + 1]
            if not value.isdecimal():
                raise BootstrapError('UFW port range/application allow requires manual review')
            port = int(value)
            if port in targets:
                expected = ['allow', 'proto', 'tcp', 'from', config['dc_ip'], 'to', 'any', 'port', str(config['receiver_port'])]
                if rule != expected:
                    raise BootstrapError('noncanonical UFW allow exposes a protected port; review manually before lockdown')
    return selected


def require_service_activation(text):
    properties = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
    if properties.get('ActiveState') in {'active', 'activating', 'deactivating'} or properties.get('UnitFileState') in {'enabled', 'enabled-runtime', 'linked', 'linked-runtime'}:
        raise BootstrapError('ssh.socket activation is not supported: switch to ssh.service from the local console and review listeners before retrying; no changes made')


def require_receiver_scoped(rules, config):
    # Old SSH allows are preserved by prepare. Receiver exposure must already be
    # absent or exactly DC-scoped; do not silently leave an earlier broad allow.
    selected = broad_rules(rules, dict(config, old_ports=[]))
    if selected:
        raise BootstrapError('existing broad Receiver UFW allow requires manual review before prepare; no rules changed')


def describe(action, config):
    steps = [
        'READ supported OS/dependencies, effective sshd and UFW configuration; reject conflicts before changes',
        'REQUIRE ssh.service activation; active/enabled ssh.socket stops before changes (local console prerequisite)',
        f'ENSURE non-root locked-password account {config["user"]}; exact public authorized_keys (0700/0600)',
        f'ENSURE symlink-free private workdir {config["workdir"]} (owner account, 0700)',
        f'ENSURE SSH TCP {config["ssh_port"]}; Receiver TCP {config["receiver_port"]} from {config["dc_ip"]} only',
    ]
    if action == 'prepare':
        steps += ['PRESERVE existing effective SSH ports, login methods and firewall access',
                  'WRITE managed SSH drop-in; sshd -t; rollback on invalid config; restart only after validation']
    else:
        steps += ['REQUIRE enrollment_verified=true after successful DC public-key login',
                  'LIST exact old-port/broad UFW allow rules; require literal YES before deleting',
                  'DISABLE password/keyboard-interactive login; configure root public-key policy',
                  'VALIDATE sshd -t and effective lockdown settings; rollback on failure; then restart']
    steps.append('PRINT all enabled host public keys/fingerprints and CAPDEMO1 registration (public only)')
    return steps


def host_keys(effective):
    paths = [line.split(' ', 1)[1] + '.pub' for line in effective.splitlines() if line.startswith('hostkey ')]
    if not paths:
        raise BootstrapError('sshd reported no host keys')
    keys = []
    for value in paths:
        path = absolute(value)
        no_symlinks(path)
        if not path.is_file() or path.stat().st_size > 16384:
            raise BootstrapError('enabled host public-key file is missing or oversized')
        key = public_key(path.read_text(encoding='ascii').strip())
        if key not in keys:
            keys.append(key)
    return keys


def registration(config, keys):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from enrollment import encode_registration
    data = {key: config[key] for key in ('id', 'host', 'ssh_port', 'user', 'workdir', 'receiver_port')}
    data.update(os='linux', host_keys=keys)
    for key in keys:
        print(key['fingerprint'] + ' ' + key['public_key'].split()[0])
    print(encode_registration(data))


def validate_registration(config, keys):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from enrollment import validate_registration_data
    data = {key: config[key] for key in ('id', 'host', 'ssh_port', 'user', 'workdir', 'receiver_port')}
    data.update(os='linux', host_keys=keys)
    validate_registration_data(data)


def execute(action, config, yes=False):
    import pwd
    if sys.version_info < (3, 9) or not hasattr(os, 'pidfd_open'):
        raise BootstrapError('python3 >= 3.9 and pidfd_open are required; no dependencies were installed')
    release = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        if '=' in line:
            name, value = line.split('=', 1)
            release[name] = value.strip('"')
    if (release.get('ID'), release.get('VERSION_ID')) not in {('ubuntu', '22.04'), ('ubuntu', '24.04'), ('debian', '12'), ('debian', '13')}:
        raise BootstrapError('supported OS: Ubuntu 22.04/24.04 or Debian 12/13')
    if os.geteuid() != 0:
        raise BootstrapError('run locally as root; dry-run does not require root')
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    dependencies = ('sshd', 'ufw', 'useradd', 'systemctl', 'nohup', 'sha256sum')
    missing = [name for name in dependencies if shutil.which(name) is None]
    if missing:
        raise BootstrapError('missing dependencies (not installed): ' + ', '.join(missing))
    socket_properties = run(['systemctl', 'show', 'ssh.socket', '--property=LoadState,ActiveState,UnitFileState'], permitted=(0, 1)).stdout
    require_service_activation(socket_properties)
    # All reads and conflict checks happen before the first mutation.
    no_symlinks(STATE)
    no_symlinks(DROPIN)
    no_symlinks(absolute(config['workdir']))
    for managed in (STATE, DROPIN):
        for parent in [*reversed(managed.parents), managed]:
            if parent.exists():
                info = parent.stat()
                if info.st_uid != 0 or info.st_mode & 0o022:
                    raise BootstrapError(f'untrusted root-managed path: {parent}')
    run(['sshd', '-t'])
    effective = run(['sshd', '-T']).stdout
    if 'usepam yes' not in effective.splitlines():
        raise BootstrapError('locked-password public-key account requires the supported UsePAM yes setup; review manually')
    keys = host_keys(effective)  # Read .pub files only, never host private keys.
    validate_registration(config, keys)
    ports = effective_ports(effective)
    if not ports:
        raise BootstrapError('cannot determine existing SSH listeners')
    public = []
    for value in config['authorized_public_key_files']:
        path = absolute(value)
        no_symlinks(path)
        if not path.is_file() or path.stat().st_size > 65536:
            raise BootstrapError('public-key input missing or oversized')
        for line in path.read_text(encoding='ascii').splitlines():
            if line.strip():
                item = public_key(line)['public_key']
                if item not in public:
                    public.append(item)
    if not public:
        raise BootstrapError('public-key input contains no keys')
    authorized = ('\n'.join(public) + '\n').encode('ascii')
    identity = {key: value for key, value in config.items() if key != 'enrollment_verified'}
    state = None
    if STATE.exists():
        state = json.loads(STATE.read_text())
        if state.get('identity') != identity or state.get('version') != 1 or state.get('phase') not in {'prepare', 'lockdown'}:
            raise BootstrapError('existing bootstrap configuration differs; manual review required')
        expected = config_bytes(state['old_ports'] + [config['ssh_port']] if state['phase'] == 'prepare' else [config['ssh_port']], state['phase'] == 'lockdown', config['allow_root_public_key'])
        require_same(DROPIN, expected)
    elif DROPIN.exists():
        raise BootstrapError('unowned managed SSH drop-in already exists')
    already_locked = state and state['phase'] == 'lockdown' and action == 'prepare'
    old_ports = state['old_ports'] if state else ports
    try:
        account = pwd.getpwnam(config['user'])
    except KeyError:
        account = None
    if account and (account.pw_uid == 0 or account.pw_shell not in ('/bin/bash', '/usr/bin/bash')):
        raise BootstrapError('existing account is incompatible')
    home = Path(account.pw_dir if account else '/home/' + config['user'])
    no_symlinks(home / '.ssh' / 'authorized_keys')
    if account:
        import grp
        if account.pw_uid in (0,) or account.pw_uid < 1000:
            raise BootstrapError('existing account is not a dedicated normal user')
        privileged = [row.gr_name for row in grp.getgrall() if config['user'] in row.gr_mem and row.gr_name in {'sudo', 'wheel', 'root'}]
        if privileged:
            raise BootstrapError('dedicated account must not be in privileged groups')
        # passwd -S is status-only; no hash/password content is read.
        status = run(['passwd', '-S', config['user']]).stdout.split()
        if len(status) < 2 or status[1] != 'L':
            raise BootstrapError('existing account must have a locked password; no credential changes were made')
    require_same(home / '.ssh' / 'authorized_keys', authorized)
    for path in (home / '.ssh', absolute(config['workdir'])):
        for parent in reversed(path.parents):
            if parent.exists():
                info = parent.stat()
                if not parent.is_dir() or info.st_mode & 0o022 or info.st_uid not in (0, account.pw_uid if account else 0):
                    raise BootstrapError(f'untrusted writable parent: {parent}')
        if path.exists() and (not path.is_dir() or not account or path.stat().st_uid != account.pw_uid or stat.S_IMODE(path.stat().st_mode) != 0o700):
            raise BootstrapError(f'existing directory ownership/mode differs: {path}')
    if (home / '.ssh' / 'authorized_keys').exists():
        info = (home / '.ssh' / 'authorized_keys').stat()
        if info.st_uid != account.pw_uid or stat.S_IMODE(info.st_mode) != 0o600:
            raise BootstrapError('existing authorized_keys ownership/mode differs')
    rules = ufw_rules(run(['ufw', 'show', 'added']).stdout)
    if action == 'prepare':
        require_receiver_scoped(rules, config)
    status = run(['ufw', 'status']).stdout
    firewall_active = status.startswith('Status: active')
    if not firewall_active and action == 'lockdown':
        raise BootstrapError('UFW is inactive; lockdown requires a successful prepare first')
    remove = []
    if action == 'lockdown':
        if not state or not config['enrollment_verified']:
            raise BootstrapError('prepare and successful DC enrollment are required before lockdown')
        # OpenSSH uses the first effective auth value. Reject an earlier include
        # that would silently defeat this managed drop-in, or an unmanaged Port.
        remove = broad_rules(rules, dict(config, old_ports=old_ports))
        for rule in remove:
            print('DELETE EXACT UFW RULE: ' + ' '.join(rule))
        if not yes and input('Type YES to close old/wide access after successful enrollment: ') != 'YES':
            raise BootstrapError('lockdown confirmation declined; no changes made')
    if already_locked:
        print('Already locked down with matching configuration; prepare will not reopen access')
        registration(config, keys)
        return
    # Mutations start here, only after every conflict preflight completed.
    if not account:
        run(['useradd', '--create-home', '--shell', '/bin/bash', config['user']])
        account = pwd.getpwnam(config['user'])
    for path in (home / '.ssh', absolute(config['workdir'])):
        # Existing parents must be real and owned by root or the dedicated user.
        missing_parents = []
        parent = path
        while not parent.exists():
            missing_parents.append(parent)
            parent = parent.parent
        if parent.stat().st_uid not in (0, account.pw_uid) or parent.stat().st_mode & 0o022:
            raise BootstrapError('untrusted writable parent; refusing directory creation')
        for item in reversed(missing_parents):
            item.mkdir(mode=0o700)
            os.chown(item, account.pw_uid, account.pw_gid)
    key_path = home / '.ssh' / 'authorized_keys'
    if not key_path.exists():
        atomic(key_path, authorized)
        os.chown(key_path, account.pw_uid, account.pw_gid)
    receiver_rule = ['allow', 'proto', 'tcp', 'from', config['dc_ip'], 'to', 'any', 'port', str(config['receiver_port'])]
    ssh_rule = ['allow', str(config['ssh_port']) + '/tcp']
    for rule in (ssh_rule, receiver_rule):
        if rule not in rules:
            run(['ufw', *rule])
    if not firewall_active:
        # Preserve every old SSH listener before activating UFW; never reset it.
        for port in old_ports:
            rule = ['allow', str(port) + '/tcp']
            if rule not in rules and rule != ssh_rule:
                run(['ufw', *rule])
        run(['ufw', '--force', 'enable'])
    previous = DROPIN.read_bytes() if DROPIN.exists() else None
    target = config_bytes([config['ssh_port']] if action == 'lockdown' else old_ports + [config['ssh_port']], action == 'lockdown', config['allow_root_public_key'])
    if previous != target:
        atomic(DROPIN, target, 0o644)
        try:
            run(['sshd', '-t'])
            new_effective = run(['sshd', '-T']).stdout
            if set(effective_ports(new_effective)) != set([config['ssh_port']] if action == 'lockdown' else old_ports + [config['ssh_port']]):
                raise BootstrapError('unmanaged SSH Port directive prevents requested listeners; review manually')
            if action == 'lockdown':
                required = ['passwordauthentication no', 'kbdinteractiveauthentication no', 'permitrootlogin ' + ('without-password' if config['allow_root_public_key'] else 'no')]
                if any(row not in new_effective.splitlines() for row in required):
                    raise BootstrapError('earlier unmanaged SSH directive defeats lockdown; review manually')
        except BaseException:
            if previous is None:
                DROPIN.unlink()
            else:
                atomic(DROPIN, previous, 0o644)
            run(['sshd', '-t'])
            raise
        run(['systemctl', 'restart', 'ssh.service'])
    if action == 'lockdown':
        for rule in remove:
            if rule not in ufw_rules(run(['ufw', 'show', 'added']).stdout):
                raise BootstrapError('UFW changed during lockdown; stopped before deleting mismatched rule')
            run(['ufw', '--force', 'delete', *rule])
    no_symlinks(STATE.parent)
    STATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(STATE, (json.dumps({'version': 1, 'identity': identity, 'phase': action, 'old_ports': old_ports}, sort_keys=True) + '\n').encode())
    registration(config, keys)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'lockdown'))
    parser.add_argument('--config', required=True)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--yes', action='store_true', help='test-only noninteractive lockdown confirmation')
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        if args.dry_run:
            for step in describe(args.action, config):
                print('DRY-RUN ' + step)
            print('DRY-RUN no host keys read, no registration emitted, no commands executed')
        else:
            execute(args.action, config, args.yes)
        return 0
    except (BootstrapError, ValueError, OSError, ImportError, subprocess.SubprocessError) as exc:
        print('BOOTSTRAP STOP: ' + str(exc), file=sys.stderr)
        return 20


if __name__ == '__main__':
    raise SystemExit(main())
