"""Windows bootstrap offline/source/dry-run checks; never mutates host state."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "host-bootstrap" / "bootstrap-windows.ps1"
POWERSHELL = (str(Path(os.environ.get("WINDIR", "C:/Windows")) /
                  "System32/WindowsPowerShell/v1.0/powershell.exe")
              if os.name == "nt" else shutil.which("pwsh"))


def fixture_public_key():
    # Public bytes only. This is not a generated/usable private key fixture.
    alg = b"ssh-ed25519"
    blob = struct.pack(">I", len(alg)) + alg + struct.pack(">I", 32) + bytes(range(1, 33))
    return "ssh-ed25519 " + base64.b64encode(blob).decode()


class WindowsBootstrapSourceTests(unittest.TestCase):
    def setUp(self):
        self.source = SCRIPT.read_text(encoding="utf-8")

    def test_no_password_literals_or_remote_machine_changes(self):
        self.assertNotIn("Set-Acl", self.source)
        self.assertNotIn("Get-WmiObject", self.source)
        self.assertNotIn("Get-CimInstance", self.source)
        self.assertNotIn("StrictHostKeyChecking=no", self.source)
        self.assertNotIn("accept-new", self.source)
        self.assertNotIn("ConvertFrom-SecureString", self.source)
        self.assertIn("$rng.GetBytes($random)", self.source)
        self.assertIn("$secure.Dispose()", self.source)

    def test_named_sids_and_no_administrator_account_assumption(self):
        for sid in ("S-1-5-32-544", "S-1-5-32-545", "S-1-5-18"):
            self.assertIn(sid, self.source)
        self.assertNotIn("-Name Administrator", self.source)
        self.assertNotIn("-Member 'Administrators'", self.source)

    def test_fresh_dacl_owner_first_and_no_sacl_write(self):
        block = self.source.split("function Set-FreshPrivateAcl", 1)[1].split("function ", 1)[0]
        self.assertLess(block.index("/setowner"), block.index("$d.SetAccessRuleProtection"))
        self.assertIn("DirectorySecurity]::new()", block)
        self.assertIn("FileSecurity]::new()", block)
        self.assertNotIn("Get-Acl", block)
        self.assertNotIn(".SetOwner(", block)
        self.assertIn("$item.SetAccessControl($d)", block)

    def test_authorization_owners_trusted_by_sid_workdir_still_strict(self):
        block = self.source.split("function Get-TrustedAuthorizationOwners", 1)[1].split("function Assert-SameExistingKeyFile", 1)[0]
        self.assertIn("WindowsIdentity]::GetCurrent().User.Value", block)
        self.assertIn("Get-LocalGroupMember -SID 'S-1-5-32-544'", block)
        self.assertIn("@('S-1-5-18','S-1-5-32-544'", block)
        self.assertIn("Test-PrivateAcl $C.workdir @($userSid,$systemSid) $userSid", self.source)
        parent = self.source.split("function Set-FreshParentAcl", 1)[1].split("function ", 1)[0]
        self.assertNotIn(".SetOwner(", parent)

    def test_validation_rollback_before_restart(self):
        block = self.source.split("function Write-ValidatedSshConfig", 1)[1].split("function ", 1)[0]
        self.assertIn("& $Sshd -t -f $Path", block)
        self.assertIn("[IO.File]::WriteAllBytes($Path,$bytes)", block)
        self.assertNotIn("Restart-Service", block)
        self.assertIn("never restart after failed validation", block)

    def test_actual_run_forbids_synthetic_host_keys_and_yes(self):
        self.assertIn("host_public_keys fixtures are only allowed with -DryRun", self.source)
        self.assertIn("production lockdown requires interactive YES", self.source)
        self.assertIn("if ($Preview)", self.source)
        self.assertLess(self.source.index("if ($Preview)"), self.source.index("$principal=[Security.Principal.WindowsPrincipal]"))

    def test_backup_inspection_is_readonly_and_restores_privilege(self):
        block = self.source.split("$BootstrapReadOnlyNativeSource = @'", 1)[1].split("'@", 1)[0]
        self.assertIn("CreateFile(path,0x00020080,7,IntPtr.Zero,3,0x02200000", block)
        self.assertIn("GetSecurityInfo(file,1,5", block)  # OWNER|DACL, never SACL.
        self.assertIn("ref previous", block)
        self.assertIn("finally", block)
        self.assertNotIn("SetSecurityInfo", block)
        self.assertNotIn("WRITE_DAC", block)

    def test_prepare_preserves_default_firewall_and_policy_is_deferred(self):
        self.assertIn("$rule.Name -like 'RemoteDesktop-*'", self.source)
        self.assertIn("CurrentUser RemoteSigned is deferred to enroll", self.source)
        self.assertNotIn("Set-ExecutionPolicy", self.source)
        # The only default OpenSSH rule disable is in lockdown, after confirmation.
        block = self.source.split("if ($WhichPhase -eq 'lockdown') {", 1)[1]
        self.assertLess(block.index("Read-Host"), block.index("$r|Disable-NetFirewallRule"))

    def test_fresh_host_key_generation_precedes_sshd_validation(self):
        block = self.source.split("# All existing-state conflicts above", 1)[1]
        self.assertLess(block.index("Ensure-HostPublicKeyPairs $candidate"), block.index("Write-ValidatedSshConfig $sshPath"))
        self.assertIn("& $SshKeygen -A", self.source)
        self.assertIn("SKIP: existing host-key pairs retained unchanged", self.source)
        self.assertIn("if ($installation.RestartNeeded)", self.source)
        self.assertIn("Metadata only: private bytes are never opened", self.source)

    def test_mtu_ping_rule_only_dc_icmp_echo(self):
        self.assertIn("-Protocol ICMPv4 -IcmpType 8 -RemoteAddress $C.dc_ip", self.source)
        self.assertIn("$icmpName='CapstoneDemo-MTU-Echo-'", self.source)
        self.assertIn("Existing MTU echo rule differs; refusing overwrite", self.source)

    def test_example_has_no_real_ip_or_key_and_suitable_workdir(self):
        c = json.loads((SCRIPT.parent / "bootstrap-windows.example.conf").read_text())
        self.assertEqual(c["host"], "192.0.2.33")
        self.assertEqual(c["user"], "capdemo")
        self.assertEqual(c["workdir"], "C:\\CapstoneDemo\\receivers\\r3")
        self.assertNotIn("password", c)


@unittest.skipUnless(POWERSHELL and Path(POWERSHELL).exists(), "Windows PowerShell unavailable")
class WindowsBootstrapLocalDryRunTests(unittest.TestCase):
    def invoke(self, argv):
        return subprocess.run([POWERSHELL, "-NoLogo", "-NoProfile", "-NonInteractive",
                               "-ExecutionPolicy", "Bypass"] + argv,
                              capture_output=True, text=True, timeout=45)

    def config(self, root):
        c = json.loads((SCRIPT.parent / "bootstrap-windows.example.conf").read_text())
        c["host_public_keys"] = [fixture_public_key()]
        p = root / "bootstrap.conf"
        p.write_text(json.dumps(c), encoding="utf-8")
        return p, c

    def test_pure_powershell_model(self):
        r = self.invoke(["-File", str(HERE / "test_bootstrap_windows.ps1"),
                         "-BootstrapScript", str(SCRIPT)])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("WINDOWS_BOOTSTRAP_PURE_TESTS_PASS", r.stdout)

    def test_both_phases_and_literal_double_dash_dry_run(self):
        with tempfile.TemporaryDirectory(prefix="capdemo-bootstrap-public-") as tmp:
            root = Path(tmp)
            p, _ = self.config(root)
            before = set(root.iterdir())
            for phase in ("prepare", "lockdown"):
                for switch in ("-DryRun", "--dry-run"):
                    with self.subTest(phase=phase, switch=switch):
                        r = self.invoke(["-File", str(SCRIPT), "-Config", str(p), "-Phase", phase, switch])
                        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                        self.assertIn("DRY_RUN: no host state inspected or changed", r.stdout)
                        self.assertIn("DRY_RUN_REGISTRATION_NOT_FOR_ENROLL", r.stdout)
                        self.assertEqual(set(root.iterdir()), before)

    def test_registration_compatible_exact_envelope_and_checksum(self):
        with tempfile.TemporaryDirectory(prefix="capdemo-bootstrap-public-") as tmp:
            p, c = self.config(Path(tmp))
            r = self.invoke(["-File", str(SCRIPT), "-Config", str(p), "-DryRun"])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            line = next(x for x in r.stdout.splitlines() if x.startswith("DRY_RUN_REGISTRATION_NOT_FOR_ENROLL "))
            code = line.split(" ", 1)[1]
            envelope = json.loads(base64.b64decode(code.removeprefix("CAPDEMO1:")))
            self.assertEqual(set(envelope), {"version", "payload", "sha256"})
            raw = base64.b64decode(envelope["payload"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), envelope["sha256"])
            d = json.loads(raw)
            self.assertEqual(set(d), {"id", "host", "ssh_port", "os", "user", "workdir", "receiver_port", "host_keys"})
            self.assertEqual(d["host_keys"][0]["public_key"], c["host_public_keys"][0])
            self.assertEqual(d["os"], "windows")

    def test_bad_schema_rejected_before_host_inspection(self):
        with tempfile.TemporaryDirectory(prefix="capdemo-bootstrap-public-") as tmp:
            root = Path(tmp)
            p, base = self.config(root)
            for field, value in (("secret", "forbidden"), ("ssh_port", True),
                                 ("host", "127.0.0.1"), ("workdir", "C:\\short"),
                                 ("workdir", "C:\\a\\b\\CON"), ("workdir", "C:\\a\\b\\x:ads")):
                with self.subTest(field=field, value=value):
                    c = dict(base)
                    c[field] = value
                    p.write_text(json.dumps(c), encoding="utf-8")
                    r = self.invoke(["-File", str(SCRIPT), "-Config", str(p), "-DryRun"])
                    self.assertEqual(r.returncode, 20, r.stdout + r.stderr)
                    self.assertIn("BOOTSTRAP_STOP:", r.stderr)
                    self.assertNotIn("CAPDEMO1:", r.stdout)


if __name__ == "__main__":
    unittest.main()
