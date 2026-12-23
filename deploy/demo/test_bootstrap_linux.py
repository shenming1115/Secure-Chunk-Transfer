"""Pure offline Linux/DC bootstrap tests; never mutate host configuration."""
import ast
import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

BOOT = Path(__file__).parent / 'host-bootstrap'
sys.path.insert(0, str(BOOT))
import linux_bootstrap as linux
import dc_bootstrap as dc


def public_fixture():
    raw = struct.pack('>I', 11) + b'ssh-ed25519' + struct.pack('>I', 32) + bytes(range(32))
    return 'ssh-ed25519 ' + base64.b64encode(raw).decode()


def linux_config():
    return {'id': 'r2', 'host': '192.0.2.20', 'dc_ip': '192.0.2.10',
            'ssh_port': 2222, 'receiver_port': 9101, 'user': 'capdemo',
            'workdir': '/home/capdemo/capstone-demo',
            'authorized_public_key_files': ['/root/capstone-demo.pub'],
            'allow_root_public_key': False, 'enrollment_verified': False}


def dc_config():
    return {'public_key_fingerprint': linux.public_key(public_fixture())['fingerprint'],
            'public_key_out': '/home/capdemo/capstone-demo.pub',
            'nats_source': '/usr/local/bin/nats-server', 'nats_version': '2.14.2',
            'nats_sha256': '0' * 64, 'r1_workdir': '/home/capdemo/capstone-demo-r1',
            'dc_ip': '192.0.2.10', 'dc_user': 'capdemo', 'dc_ssh_port': 22,
            'r1_receiver_port': 9101, 'hosts_file': '/home/capdemo/demo/hosts.json',
            'mtu_min': 1280, 'mtu_margin': 32, 'probe_log': '/var/log/capstone-demo-mtu-probes.jsonl'}


class ConfigTests(unittest.TestCase):
    def load(self, data, loader):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bootstrap.conf'
            path.write_text(json.dumps(data), encoding='utf-8')
            return loader(path)

    def test_linux_valid(self):
        self.assertEqual(self.load(linux_config(), linux.load_config), linux_config())

    def test_linux_extra_secret_field_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), unexpected='synthetic-negative-test'), linux.load_config)

    def test_linux_root_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), user='root'), linux.load_config)

    def test_linux_private_path_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), authorized_public_key_files=['/root/not-public']), linux.load_config)

    def test_linux_shallow_directory_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), workdir='/data'), linux.load_config)

    def test_linux_loopback_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), host='127.0.0.1'), linux.load_config)

    def test_linux_duplicate_keys_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), authorized_public_key_files=['/a.pub', '/a.pub']), linux.load_config)

    def test_linux_port_collision_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), receiver_port=2222), linux.load_config)

    def test_linux_path_traversal_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(linux_config(), workdir='/home/capdemo/../data'), linux.load_config)

    def test_dc_valid(self):
        self.assertEqual(self.load(dc_config(), dc.load_config), dc_config())

    def test_dc_full_sha_required(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(dc_config(), nats_sha256='12345678'), dc.load_config)

    def test_dc_dedicated_fingerprint_required(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(dc_config(), public_key_fingerprint='first-loaded-key'), dc.load_config)

    def test_dc_arbitrary_root_log_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            self.load(dict(dc_config(), probe_log='/etc/not-a-log'), dc.load_config)

    def test_public_fingerprint_and_no_comment(self):
        line = public_fixture()
        key = linux.public_key(line + ' public fixture')
        raw = base64.b64decode(line.split()[1])
        self.assertEqual(key['public_key'], line)
        self.assertEqual(key['fingerprint'], 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('='))

    def test_public_key_options_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            linux.public_key('command="anything" ' + public_fixture())


class FirewallAndSshTests(unittest.TestCase):
    def test_prepare_preserves_old_ports(self):
        text = linux.config_bytes([22, 2222, 22], False, False).decode()
        self.assertEqual(text.count('Port 22\n'), 1)
        self.assertIn('Port 2222\n', text)
        self.assertNotIn('PasswordAuthentication', text)

    def test_lockdown_policy(self):
        text = linux.config_bytes([2222], True, False).decode()
        self.assertIn('PasswordAuthentication no', text)
        self.assertIn('KbdInteractiveAuthentication no', text)
        self.assertIn('PermitRootLogin no', text)
        self.assertNotIn('Port 22\n', text)

    def test_root_public_policy(self):
        self.assertIn(b'PermitRootLogin prohibit-password', linux.config_bytes([2222], True, True))

    def test_exact_rule_deletion_without_numbers(self):
        text = 'ufw allow 22/tcp\nufw allow 9101/tcp\nufw allow proto tcp from 192.0.2.10 to any port 9101\n'
        rules = linux.ufw_rules(text)
        selected = linux.broad_rules(rules, dict(linux_config(), old_ports=[22]))
        self.assertEqual(selected, [['allow', '22/tcp'], ['allow', '9101/tcp']])

    def test_expanded_broad_receiver_rule_selected(self):
        rules = linux.ufw_rules('ufw allow proto tcp from any to any port 9101\n')
        self.assertEqual(linux.broad_rules(rules, dict(linux_config(), old_ports=[22])), rules)

    def test_unrecognized_application_stops(self):
        with self.assertRaises(linux.BootstrapError):
            linux.broad_rules([['allow', 'Unknown-App']], dict(linux_config(), old_ports=[22]))

    def test_all_ports_broad_rule_stops(self):
        with self.assertRaises(linux.BootstrapError):
            linux.broad_rules([['allow', 'from', 'any', 'to', 'any']], dict(linux_config(), old_ports=[22]))

    def test_port_range_broad_rule_stops(self):
        with self.assertRaises(linux.BootstrapError):
            linux.broad_rules([['allow', '8000:9999/tcp']], dict(linux_config(), old_ports=[22]))

    def test_effective_ports(self):
        self.assertEqual(linux.effective_ports('port 22\nport 2222\nport 22\n'), [22, 2222])

    def test_active_socket_preflight_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            linux.require_service_activation('LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n')

    def test_enabled_inactive_socket_preflight_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            linux.require_service_activation('LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n')

    def test_service_only_activation_allowed(self):
        linux.require_service_activation('LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n')

    def test_prepare_broad_receiver_rule_rejected(self):
        with self.assertRaises(linux.BootstrapError):
            linux.require_receiver_scoped([['allow', '9101/tcp']], linux_config())

    def test_prepare_old_ssh_and_dc_receiver_allowed(self):
        linux.require_receiver_scoped([['allow', '22/tcp'], ['allow', 'proto', 'tcp', 'from', '192.0.2.10', 'to', 'any', 'port', '9101']], linux_config())

    def test_conflicting_file_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'existing'
            path.write_bytes(b'old')
            with self.assertRaises(linux.BootstrapError):
                linux.require_same(path, b'new')
            self.assertEqual(path.read_bytes(), b'old')

    def test_sshd_validation_before_restart_and_rollback(self):
        source = (BOOT / 'linux_bootstrap.py').read_text()
        restart = source.index("run(['systemctl', 'restart', 'ssh.service'])")
        self.assertLess(source.index("run(['sshd', '-t'])", source.index('atomic(DROPIN, target')), restart)
        self.assertLess(source.index('atomic(DROPIN, previous'), restart)
        self.assertIn('except BaseException:', source)

    def test_locked_prepare_preflights_drift_before_return(self):
        source = (BOOT / 'linux_bootstrap.py').read_text()
        position = source.index('if already_locked:')
        self.assertLess(source.index("require_same(home / '.ssh' / 'authorized_keys', authorized)"), position)
        self.assertLess(source.index('require_receiver_scoped(rules, config)'), position)
        self.assertLess(position, source.index('# Mutations start here'))


class DCTests(unittest.TestCase):
    def test_matching_r1_preserves_other_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'hosts.json'
            row = dc.r1_row(dc_config())
            prior = {'hosts': [row, {'id': 'r2', 'synthetic': 'preserve'}]}
            path.write_text(json.dumps(prior))
            self.assertEqual(json.loads(dc.merged_hosts(path, row)), prior)

    def test_different_r1_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'hosts.json'
            prior = {'hosts': [dict(dc.r1_row(dc_config()), ssh_port=9999)]}
            original = json.dumps(prior)
            path.write_text(original)
            with self.assertRaises(linux.BootstrapError):
                dc.merged_hosts(path, dc.r1_row(dc_config()))
            self.assertEqual(path.read_text(), original)

    def test_duplicate_ids_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'hosts.json'
            path.write_text(json.dumps({'hosts': [{'id': 'r1'}, {'id': 'r1'}]}))
            with self.assertRaises(linux.BootstrapError):
                dc.merged_hosts(path, dc.r1_row(dc_config()))

    def test_r1_is_loopback_receiver(self):
        row = dc.r1_row(dc_config())
        self.assertEqual(row['receiver_listen'], '127.0.0.1:9101')
        self.assertEqual(row['public_url'], 'http://127.0.0.1:9101')

    def test_mtu_no_blackhole_no_route(self):
        def probe(host, size):
            return {'mtu': size, 'ok': True, 'feedback': False, 'returncode': 0, 'output': ''}
        result = dc.discover_mtu('192.0.2.20', 1280, 1500, 32, probe)
        self.assertIsNone(result['route_mtu'])
        self.assertEqual(result['classification'], 'NO_BLACKHOLE_OBSERVED')

    def test_mtu_binary_search_margin(self):
        def probe(host, size):
            return {'mtu': size, 'ok': size <= 1414, 'feedback': False, 'returncode': int(size > 1414), 'output': ''}
        result = dc.discover_mtu('192.0.2.20', 1280, 1500, 32, probe)
        self.assertEqual(result['max_successful_mtu'], 1414)
        self.assertEqual(result['route_mtu'], 1382)
        self.assertEqual(result['classification'], 'SILENT_DF_BLACKHOLE_OBSERVED')

    def test_mtu_filtered_baseline_not_claimed(self):
        def probe(host, size):
            return {'mtu': size, 'ok': False, 'feedback': False, 'returncode': 1, 'output': ''}
        result = dc.discover_mtu('192.0.2.20', 1280, 1500, 32, probe)
        self.assertIsNone(result['route_mtu'])
        self.assertEqual(result['classification'], 'INCONCLUSIVE_BASELINE_FAILED')

    def test_explicit_pmtu_feedback_not_blackhole(self):
        def probe(host, size):
            return {'mtu': size, 'ok': size <= 1414, 'feedback': size > 1414, 'returncode': int(size > 1414), 'output': ''}
        result = dc.discover_mtu('192.0.2.20', 1280, 1500, 32, probe)
        self.assertIsNone(result['route_mtu'])
        self.assertEqual(result['classification'], 'EXPLICIT_PMTU_FEEDBACK')

    def test_route_preserves_gateway(self):
        row = {'host': '192.0.2.20', 'dev': 'eth0', 'src': '192.0.2.10', 'via': '192.0.2.1', 'mtu': 1382, 'advmss': 1342}
        result = json.loads(dc.route_document({'version': 1, 'routes': []}, row))
        self.assertEqual(result['routes'][0]['via'], '192.0.2.1')
        self.assertIn(b"via=['via',r['via']]", dc.ROUTE_HELPER)
        compile(dc.ROUTE_HELPER, '<root-owned-route-helper>', 'exec')

    def test_existing_different_route_stops(self):
        row = {'host': '192.0.2.20', 'dev': 'eth0', 'src': '192.0.2.10', 'via': None, 'mtu': 1382, 'advmss': 1342}
        with self.assertRaises(linux.BootstrapError):
            dc.route_document({'version': 1, 'routes': [dict(row, mtu=1400)]}, row)

    def test_no_private_key_or_ssh_command(self):
        tree = ast.parse((BOOT / 'dc_bootstrap.py').read_text())
        lists = [node for node in ast.walk(tree) if isinstance(node, ast.List)]
        heads = [node.elts[0].value for node in lists if node.elts and isinstance(node.elts[0], ast.Constant) and isinstance(node.elts[0].value, str)]
        self.assertNotIn('ssh', heads)
        self.assertNotIn('scp', heads)
        self.assertIn('ssh-add', heads)

    def test_shared_enrollment_lock(self):
        self.assertIn("hosts.name + '.enroll-lock'", (BOOT / 'dc_bootstrap.py').read_text())

    def test_route_source_guard_precedes_probe_and_changes(self):
        source = (BOOT / 'dc_bootstrap.py').read_text()
        guard = source.index("if src != config['dc_ip']:")
        self.assertLess(guard, source.index('result = discover_mtu('))
        self.assertLess(guard, source.index('updated = route_document(previous, row)'))
        branch = source[guard:source.index("if gateway is not None", guard)]
        self.assertIn('raise BootstrapError', branch)


class DryRunTests(unittest.TestCase):
    def invoke(self, module, data, action, target=None):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'bootstrap.conf'
            config.write_text(json.dumps(data))
            argv = [action, '--config', str(config), '--dry-run']
            if target:
                target_file = Path(directory) / 'target.json'
                target_file.write_text(json.dumps(target))
                argv += ['--target-config', str(target_file)]
            output = io.StringIO()
            with mock.patch.object(module, 'run', side_effect=AssertionError('dry-run must execute no command')), contextlib.redirect_stdout(output):
                self.assertEqual(module.main(argv), 0)
            return output.getvalue()

    def test_linux_prepare_dry_run(self):
        text = self.invoke(linux, linux_config(), 'prepare')
        self.assertIn('PRESERVE', text)
        self.assertIn('no host keys read', text)

    def test_linux_lockdown_dry_run(self):
        text = self.invoke(linux, linux_config(), 'lockdown')
        self.assertIn('REQUIRE enrollment_verified', text)
        self.assertIn('literal YES', text)

    def test_dc_init_dry_run(self):
        self.assertIn('no ssh-agent access', self.invoke(dc, dc_config(), 'init'))

    def test_dc_mtu_dry_run(self):
        text = self.invoke(dc, dc_config(), 'mtu', {'host': '192.0.2.20'})
        self.assertIn('binary-search', text)
        self.assertIn('no network commands', text)


if __name__ == '__main__':
    unittest.main()
