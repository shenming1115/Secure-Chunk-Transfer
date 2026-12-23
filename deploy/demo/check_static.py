#!/usr/bin/env python3
"""Local source/Git review only. Never imports deployment code or runs a role."""
import ast
import base64
import collections
import datetime as dt
import hashlib
import json
import math
from pathlib import Path
import re
import stat
import subprocess
import sys

BASE = "03ba3a7432c157128e3f1538346343eb086c10b0"
PREFIX = "deploy/demo/"
ALLOWED = {
    ".gitignore", "build.sh", "hosts.example.json", "README.md", "demo.py",
    "remote_linux.py", "remote_windows.ps1", "test_demo.py", "test_remote.py", "test_session_dashboard.py",
    "test_windows_integration.py", "check_static.py",
    "enrollment.py", "test_enrollment.py", "test_bootstrap_linux.py", "test_bootstrap_windows.py",
    "session_export.py", "test_session_export.py",
    "replay_publish.py", "test_replay_publish.py", "replay_site.py", "test_replay_site.py",
    "test_bootstrap_windows.ps1", "progress.py", "test_progress.py",
    "host-bootstrap/bootstrap-linux.sh", "host-bootstrap/linux_bootstrap.py",
    "host-bootstrap/bootstrap-dc.sh", "host-bootstrap/dc_bootstrap.py",
    "host-bootstrap/bootstrap-windows.ps1", "host-bootstrap/bootstrap-linux.example.conf",
    "host-bootstrap/bootstrap-dc.example.conf", "host-bootstrap/bootstrap-windows.example.conf",
}
FIX5_BASE = "636a777dac196f7a9c9fdd065d8a37b7d6dd8f8d"
SESSION_ROUND2_BASE = "da1cf14c516908db7abab062ba89805afc327237"
SESSION_ROUND3_BASE = "4d4455a3614a2a2905f459c11951fbdb797daea7"
SESSION_SOURCE_PATHS = {
    "cmd/transferctl/main.go", "cmd/transferctl/session.go", "cmd/transferctl/session_test.go",
    "cmd/coordinator/main.go", "cmd/coordinator/multi.go", "cmd/coordinator/multi_session_observation.go",
    "cmd/coordinator/multi_session_observation_test.go", "cmd/coordinator/multi_session_fixture_integration_test.go",
    "internal/transferctl/console.go", "internal/transferctl/session.go", "internal/transferctl/session_test.go",
    "internal/transferctl/session_status.go", "internal/transferctl/session_status_test.go", "internal/transferctl/session_model.go",
    "internal/transferctl/session_model_diagnostics.go", "internal/transferctl/session_model_test.go",
    "internal/transferctl/session_model_fixtures_test.go", "internal/transferctl/session_browser_test.go",
    "internal/transferctl/consoleui/session_handler.go", "internal/transferctl/consoleui/session_handler_test.go",
    "internal/transferctl/consoleui/assets/session.html", "internal/transferctl/consoleui/assets/session.js",
    "internal/transferctl/consoleui/assets/session.css", "scripts/test-transfer-session-browser.cjs", "docs/transferctl-session.md",
    "internal/transferctl/testdata/session/provenance.json",
    "cmd/coordinator/multi_session_live_integration_test.go", "internal/transferctl/session_live_test.go",
    "internal/transferctl/session_metadata.go", "internal/transferctl/session_metadata_test.go",
    "scripts/test-transfer-session-live-browser.cjs",
    *{"internal/transferctl/testdata/session/" + name + suffix
      for name in ("normal", "before84", "blackhole", "malicious")
      for suffix in (".events.jsonl.gz", ".manifest.public.json")},
}
SESSION_EXISTING_PATHS = {"cmd/transferctl/main.go", "cmd/coordinator/main.go", "cmd/coordinator/multi.go",
                          "internal/transferctl/console.go"}
SESSION_ROUND2_PATHS = {
    "cmd/transferctl/session.go", "cmd/transferctl/session_test.go",
    "cmd/coordinator/multi_session_live_integration_test.go",
    "internal/transferctl/session_live_test.go", "internal/transferctl/session_metadata.go",
    "internal/transferctl/session_metadata_test.go", "internal/transferctl/session_model.go",
    "internal/transferctl/session_model_diagnostics.go", "internal/transferctl/session_model_test.go",
    "internal/transferctl/session_model_fixtures_test.go", "internal/transferctl/consoleui/session_handler_test.go",
    "internal/transferctl/consoleui/assets/session.html", "internal/transferctl/consoleui/assets/session.js",
    "internal/transferctl/consoleui/assets/session.css", "scripts/test-transfer-session-browser.cjs",
    "scripts/test-transfer-session-live-browser.cjs", "docs/transferctl-session.md",
}
SESSION_ROUND2_NEW = {
    "cmd/coordinator/multi_session_live_integration_test.go", "internal/transferctl/session_live_test.go",
    "internal/transferctl/session_metadata.go", "internal/transferctl/session_metadata_test.go",
    "scripts/test-transfer-session-live-browser.cjs",
}
SESSION_ROUND3_PATHS = {
    "cmd/transferctl/session.go", "cmd/transferctl/session_round3_test.go", "internal/transferctl/console.go",
    "internal/transferctl/session.go", "internal/transferctl/session_test.go", "internal/transferctl/session_browser_test.go",
    "internal/transferctl/session_model.go",
    "internal/transferctl/session_archive.go", "internal/transferctl/session_archive_public.go", "internal/transferctl/session_archive_test.go",
    "internal/transferctl/session_auth.go", "internal/transferctl/session_auth_test.go",
    "internal/transferctl/session_follow.go", "internal/transferctl/session_follow_test.go",
    "internal/transferctl/consoleui/session_handler.go", "internal/transferctl/consoleui/session_assets_round3_test.go",
    "internal/transferctl/consoleui/session_handler_test.go", "internal/transferctl/consoleui/assets/session.html",
    "internal/transferctl/consoleui/assets/session.js", "internal/transferctl/consoleui/assets/session-topology.js",
    "internal/transferctl/consoleui/assets/session-topology-model.js", "internal/transferctl/consoleui/assets/session-topology.css",
    "internal/transferctl/consoleui/assets/vendor/three/three.module.js", "internal/transferctl/consoleui/assets/vendor/three/three.core.js",
    "internal/transferctl/consoleui/assets/vendor/three/LICENSE", "internal/transferctl/consoleui/assets/vendor/three/SHA256SUMS",
    "THIRD_PARTY.md", "scripts/test-transfer-session-browser.cjs", "scripts/test-transfer-session-topology-model.cjs",
    "scripts/encode-session-preview.py", "docs/transferctl-session.md", "scripts/test-transfer-session-live-browser.cjs",
    "internal/transferctl/consoleui/assets/session-icon.svg",
}
SESSION_ROUND3_NEW = {
    "cmd/transferctl/session_round3_test.go", "internal/transferctl/session_archive.go", "internal/transferctl/session_archive_public.go",
    "internal/transferctl/session_archive_test.go", "internal/transferctl/session_auth.go", "internal/transferctl/session_auth_test.go",
    "internal/transferctl/session_follow.go", "internal/transferctl/session_follow_test.go",
    "internal/transferctl/consoleui/session_assets_round3_test.go", "internal/transferctl/consoleui/assets/session-topology.js",
    "internal/transferctl/consoleui/assets/session-topology-model.js", "internal/transferctl/consoleui/assets/session-topology.css",
    "internal/transferctl/consoleui/assets/vendor/three/three.module.js", "internal/transferctl/consoleui/assets/vendor/three/three.core.js",
    "internal/transferctl/consoleui/assets/vendor/three/LICENSE", "internal/transferctl/consoleui/assets/vendor/three/SHA256SUMS",
    "THIRD_PARTY.md", "scripts/test-transfer-session-topology-model.cjs", "scripts/encode-session-preview.py",
    "internal/transferctl/consoleui/assets/session-icon.svg",
}
SESSION_SOURCE_PATHS |= SESSION_ROUND3_PATHS
SESSION_ROUND4_BASE = "4d4455a3614a2a2905f459c11951fbdb797daea7"
SESSION_ROUND4_PATHS = {
    'THIRD_PARTY.md',
    'cmd/transferctl/session.go',
    'cmd/transferctl/session_round3_test.go',
    'docs/transferctl-session-design.md',
    'docs/transferctl-session.md',
    'internal/transferctl/console.go',
    'internal/transferctl/consoleui/assets/session-icon.svg',
    'internal/transferctl/consoleui/assets/session-topology-model.js',
    'internal/transferctl/consoleui/assets/session-topology.css',
    'internal/transferctl/consoleui/assets/session-topology.js',
    'internal/transferctl/consoleui/assets/session-view-model.js',
    'internal/transferctl/consoleui/assets/session.css',
    'internal/transferctl/consoleui/assets/session.html',
    'internal/transferctl/consoleui/assets/session.js',
    'internal/transferctl/consoleui/assets/vendor/three/LICENSE',
    'internal/transferctl/consoleui/assets/vendor/three/SHA256SUMS',
    'internal/transferctl/consoleui/assets/vendor/three/three.core.js',
    'internal/transferctl/consoleui/assets/vendor/three/three.module.js',
    'internal/transferctl/consoleui/session_assets_round3_test.go',
    'internal/transferctl/consoleui/session_handler.go',
    'internal/transferctl/consoleui/session_handler_test.go',
    'internal/transferctl/session.go',
    'internal/transferctl/session_archive.go',
    'internal/transferctl/session_archive_public.go',
    'internal/transferctl/session_archive_test.go',
    'internal/transferctl/session_auth.go',
    'internal/transferctl/session_auth_test.go',
    'internal/transferctl/session_browser_test.go',
    'internal/transferctl/session_follow.go',
    'internal/transferctl/session_follow_test.go',
    'internal/transferctl/session_model.go',
    'internal/transferctl/session_test.go',
    'scripts/encode-session-preview.py',
    'scripts/test-transfer-session-browser.cjs',
    'scripts/test-transfer-session-live-browser.cjs',
    'scripts/test-transfer-session-topology-model.cjs',
    'scripts/test-transfer-session-view-model.cjs',
    'scripts/vendor/axe-core/LICENSE',
    'scripts/vendor/axe-core/SHA256SUMS',
    'scripts/vendor/axe-core/axe.min.js',
}
SESSION_ROUND4_NEW = {
    'THIRD_PARTY.md',
    'cmd/transferctl/session_round3_test.go',
    'docs/transferctl-session-design.md',
    'internal/transferctl/consoleui/assets/session-icon.svg',
    'internal/transferctl/consoleui/assets/session-topology-model.js',
    'internal/transferctl/consoleui/assets/session-topology.css',
    'internal/transferctl/consoleui/assets/session-topology.js',
    'internal/transferctl/consoleui/assets/session-view-model.js',
    'internal/transferctl/consoleui/assets/vendor/three/LICENSE',
    'internal/transferctl/consoleui/assets/vendor/three/SHA256SUMS',
    'internal/transferctl/consoleui/assets/vendor/three/three.core.js',
    'internal/transferctl/consoleui/assets/vendor/three/three.module.js',
    'internal/transferctl/consoleui/session_assets_round3_test.go',
    'internal/transferctl/session_archive.go',
    'internal/transferctl/session_archive_public.go',
    'internal/transferctl/session_archive_test.go',
    'internal/transferctl/session_auth.go',
    'internal/transferctl/session_auth_test.go',
    'internal/transferctl/session_follow.go',
    'internal/transferctl/session_follow_test.go',
    'scripts/encode-session-preview.py',
    'scripts/test-transfer-session-topology-model.cjs',
    'scripts/test-transfer-session-view-model.cjs',
    'scripts/vendor/axe-core/LICENSE',
    'scripts/vendor/axe-core/SHA256SUMS',
    'scripts/vendor/axe-core/axe.min.js',
}
SESSION_SOURCE_PATHS |= SESSION_ROUND4_PATHS
SESSION_ROUND4B_BASE = "a25335cd779f50d474656c4d61005f689c35faff"
SESSION_ROUND4B_PATHS = {
    "cmd/coordinator/multi_session_live_integration_test.go", "cmd/transferctl/session.go",
    "docs/transferctl-session-design.md", "docs/transferctl-session.md",
    "internal/transferctl/consoleui/assets/session-topology-model.js",
    "internal/transferctl/consoleui/assets/session-topology.css",
    "internal/transferctl/consoleui/assets/session-topology.js",
    "internal/transferctl/consoleui/assets/session-view-model.js",
    "internal/transferctl/consoleui/assets/session.css", "internal/transferctl/consoleui/assets/session.html",
    "internal/transferctl/consoleui/assets/session.js", "internal/transferctl/session.go",
    "internal/transferctl/session_browser_test.go", "internal/transferctl/session_follow.go",
    "internal/transferctl/session_model.go", "internal/transferctl/session_status.go",
    "internal/transferctl/session_loading.go", "internal/transferctl/session_loading_test.go",
    "internal/transferctl/session_loading_browser_test.go", "scripts/test-session-loading-browser.cjs",
    "scripts/test-transfer-session-browser.cjs", "scripts/test-transfer-session-topology-model.cjs",
    "scripts/test-transfer-session-view-model.cjs",
}
SESSION_ROUND4B_NEW = {
    "internal/transferctl/session_loading.go", "internal/transferctl/session_loading_test.go",
    "internal/transferctl/session_loading_browser_test.go", "scripts/test-session-loading-browser.cjs",
}
SESSION_SOURCE_PATHS |= SESSION_ROUND4B_PATHS
SESSION_ROUND5_BASE = "5f61380aeda4dc4b41df2092a84a6730c3d71836"
SESSION_ROUND5_PATHS = {
    ".gitignore", "cmd/transferctl/main.go", "cmd/transferctl/publish_replay.go", "cmd/transferctl/publish_replay_test.go",
    "internal/transferctl/public_replay.go", "internal/transferctl/public_replay_test.go",
    "internal/transferctl/consoleui/assets/session-topology-model.js",
    "internal/transferctl/consoleui/assets/session-topology.js",
    "internal/transferctl/consoleui/assets/session-topology.css", "internal/transferctl/consoleui/assets/session.js",
    "internal/transferctl/consoleui/assets/session.css",
    "internal/transferctl/consoleui/assets/session-public-replay.js",
    "internal/transferctl/consoleui/assets/session-catalog.html", "internal/transferctl/consoleui/assets/session-catalog.css",
    "internal/transferctl/consoleui/assets/session-catalog.js", "scripts/test-transfer-session-topology-model.cjs",
    "scripts/test-transfer-session-browser.cjs", "scripts/generate-public-replay-fixtures.py",
    "scripts/test-static-replay-model.cjs", "scripts/test-static-replay-browser.cjs", "docs/transferctl-static-replay.md",
}
SESSION_ROUND5_NEW = {
    "cmd/transferctl/publish_replay.go", "cmd/transferctl/publish_replay_test.go",
    "internal/transferctl/public_replay.go", "internal/transferctl/public_replay_test.go",
    "internal/transferctl/consoleui/assets/session-public-replay.js",
    "internal/transferctl/consoleui/assets/session-catalog.html", "internal/transferctl/consoleui/assets/session-catalog.css",
    "internal/transferctl/consoleui/assets/session-catalog.js", "scripts/generate-public-replay-fixtures.py",
    "scripts/test-static-replay-model.cjs", "scripts/test-static-replay-browser.cjs", "docs/transferctl-static-replay.md",
}
SESSION_SOURCE_PATHS |= SESSION_ROUND5_PATHS
SESSION_ROUND5B_BASE = "3eaf5e89bda4bcd40e294b6b367899c503f7e758"
SESSION_ROUND5B_NEW = {"internal/transferctl/consoleui/assets/session-site-config.json", "docs/transferctl-static-publish.md"}
SESSION_ROUND5_PATHS |= SESSION_ROUND5B_NEW
SESSION_ROUND5_NEW |= SESSION_ROUND5B_NEW
SESSION_SOURCE_PATHS |= SESSION_ROUND5B_NEW
SESSION_ROUND5C_BASE = "66fc1ac8255528587fb2cbb084ef47e7e147b58d"
SESSION_ROUND5C_PATHS = {
    "internal/transferctl/session_model.go", "internal/transferctl/public_replay.go",
    "internal/transferctl/session_empty_reason_test.go", "docs/transferctl-session-round5c-audit.md",
    "internal/transferctl/source.go",
}
SESSION_ROUND5C_NEW = {"internal/transferctl/session_empty_reason_test.go", "docs/transferctl-session-round5c-audit.md"}
SESSION_ROUND5_PATHS |= SESSION_ROUND5C_PATHS
SESSION_ROUND5_NEW |= SESSION_ROUND5C_NEW
SESSION_SOURCE_PATHS |= SESSION_ROUND5C_PATHS
SESSION_EXISTING_PATHS |= {".gitignore", "internal/transferctl/source.go"}
SESSION_LOCAL_PREP_BASE = "e699896472b6040b2ad038899b39b0d990987129"
SESSION_LOCAL_PREP_FIRST = "ae2d1085a0f9d752f5adef1ca2e71d2ef17672fa"
SESSION_LOCAL_PREP_REVIEWED = "4457f6bd66020f3d5ec8242c0711e556974cc969"
SESSION_LOCAL_PREP_METADATA_PATH = "deploy/demo/check_static.py"
SESSION_LOCAL_PREP_METADATA = "e12f95c4140b149e9cb7b98e4a42dcc55d1f19fe"
SESSION_ROUND6_BASE = SESSION_LOCAL_PREP_METADATA
SESSION_ROUND6_PATHS = {
    "internal/transferctl/consoleui/assets/session-public-replay.js",
    "scripts/test-static-replay-model.cjs",
    "internal/transferctl/consoleui/assets/session.html",
    "internal/transferctl/consoleui/assets/session.js",
    "internal/transferctl/consoleui/assets/session.css",
    "internal/transferctl/consoleui/assets/session-topology.js",
    "internal/transferctl/consoleui/assets/session-topology-model.js",
    "internal/transferctl/consoleui/assets/session-topology.css",
    "internal/transferctl/consoleui/assets/session-view-model.js",
    "internal/transferctl/consoleui/assets/session-catalog.html",
    "internal/transferctl/consoleui/assets/session-catalog.js",
    "internal/transferctl/consoleui/assets/session-catalog.css",
    "scripts/test-transfer-session-topology-model.cjs",
    "scripts/test-transfer-session-view-model.cjs",
    "scripts/test-transfer-session-browser.cjs",
    "scripts/test-transfer-session-live-browser.cjs",
    "scripts/test-session-loading-browser.cjs",
    "scripts/test-static-replay-browser.cjs",
    "scripts/test-transfer-session-round6-browser.cjs",
    "deploy/demo/check_static.py",
}
SESSION_LOCAL_PREP_PATHS = {
    "internal/transferctl/consoleui/assets/session.js",
    "internal/transferctl/consoleui/assets/session-view-model.js",
    "internal/transferctl/consoleui/assets/session-topology.js",
    "internal/transferctl/consoleui/assets/session-topology-model.js",
    "internal/transferctl/consoleui/assets/session-not-found.html",
    "scripts/test-transfer-session-view-model.cjs", "scripts/test-transfer-session-topology-model.cjs",
    "scripts/test-transfer-session-browser.cjs", "scripts/test-static-replay-browser.cjs",
    "docs/transferctl-static-publish.md", "docs/transferctl-static-replay.md",
}
SESSION_SOURCE_PATHS |= SESSION_LOCAL_PREP_PATHS | SESSION_ROUND6_PATHS
MAX_SCAN_BYTES = 32 * 1024 * 1024
# Exact source identities authorized for fix4 and fix4b; every other original path stays frozen.
GO_FIX4_PINS = {'cmd/agent/main.go': 'c5df8ba3b2d84ae0fc909431a5d07c9c0d755d40bbce92d81762535e1f8351dc', 'cmd/coordinator/main.go': 'c46fb5130dd3dc8e38ec42ec1c53b5f3d2aa7017a0b2b252cdea503d8c0504a4', 'cmd/coordinator/multi.go': '74748c510fd9728d5ac9179d2372def23ab29366f1f47c0d86aef9fc7294f51e', 'cmd/coordinator/multi_invariant_test.go': '2f40f28cd515f168a6169adb3a8397cc4e593712b7ce466230e40744465972a5', 'cmd/coordinator/multi_io_test.go': 'ddedf33b168ce60dae6d34366deda0828ecb4f16c2471f626f98964ba0be8de4', 'cmd/coordinator/multi_isolation_integration_test.go': 'f2e547e5ee780354cabd791c130af8ca9d33b7f87b479fe66685d69581c5f3e4', 'cmd/coordinator/multi_ledger_integration_test.go': 'fbe09edf8ff2d21bfbcad8e2207e8f8f7f0e6d1827e1a46c1a92cb740a148e68', 'cmd/coordinator/multi_probe_test.go': '56f6446e1b6ec55480a00c085d4033da5925f9061eda3e49ad81322901c2cae7', 'cmd/coordinator/multi_test.go': '179f18e7b1738e9cb2cb31e7dbd120c17a217d8b9d3c74d728ed203d9fead0aa', 'internal/agent/upload_timeouts_test.go': 'f82370b74ce4f3185cbdcb16dbc33e0191b8cf256ba5c0f2a4283cdfb08bcda3', 'internal/agent/worker.go': '6096b21d9ac285e1aa1184af8f646df3afb3e1d8b402eeb7f69f85db4d5a2ffa', 'internal/receiver/ledger_budget_test.go': 'e7f4cedc03b1ff4390a97ab87ced42775c093388e98337d2e4c6ff9a89f0f765', 'internal/receiver/resources.go': 'cd2fb1d4f66f20d89a88543bdd091ed720bae5373cd1e50f14a8d2897439e431'}
GO_FIX4_NEW = ['cmd/coordinator/multi_invariant_test.go', 'cmd/coordinator/multi_isolation_integration_test.go', 'cmd/coordinator/multi_ledger_integration_test.go', 'cmd/coordinator/multi_probe_test.go', 'internal/agent/upload_timeouts_test.go', 'internal/receiver/ledger_budget_test.go']

# Round6's reviewed commit bounds its historical scope checks; later work is
# limited by FINALIZATION_FIX_PATHS and these pins.
ROUND6_REVIEWED = "e7b867857356f84eb44e1207349da5396964e387"
FINALIZATION_FIX_PATHS = {
    "cmd/coordinator/multi.go", "cmd/coordinator/multi_finalize_test.go", "cmd/coordinator/multi_ledger_integration_test.go",
    "internal/receiver/finalize.go", "internal/receiver/finalize_test.go", "internal/receiver/history.go",
    "internal/receiver/ledger_budget_test.go", "internal/receiver/store.go", "internal/storageutil/snapshot.go",
    "deploy/demo/check_static.py",
}
# Exact source identities authorized for the 1 GiB finalization fix.
GO_FIX4_PINS.update({
    'cmd/coordinator/multi.go': 'e7783d8355719a765d314a6613e13fd84eca7fffa8e741a3a56d62041a703c22',
    'cmd/coordinator/multi_ledger_integration_test.go': '7738824c9d87871f47e33b62631b7f72ee6be478386ecbfae74a99c3770cda6b',
    'internal/receiver/history.go': 'b9f2297836e0ad640cdfc299d69a91f228b0ae8b619bdb673c189337beef7e0b',
    'internal/receiver/ledger_budget_test.go': '767e396d122a0acbb5d77e29db90b87558331831ba2450ad1007e0c89d8d467c',
    'internal/receiver/store.go': '237bffabe1e7ba44d193357fccb3a36a514454e29a5d442ed60c6f740a33df39',
    'internal/storageutil/snapshot.go': '7ee1b41e91c7dcb98da17f266e4500f5d2b87a6dbe3e5433c25d7bcb527c3413',
    'cmd/coordinator/multi_finalize_test.go': 'e14195410cb2bf95ba3fdd65286851f1f4f0f0b5b1562ce1ee42b8b2d0d4fed0',
    'internal/receiver/finalize.go': '477788ee8a6401fe7032ab1f284d0d8fc091f2b9baeb8da8a58bd42b7e33db0e',
    'internal/receiver/finalize_test.go': '6357fe28ae35a1557d22465b0689ab5ef6b9f17091470c9f0911f4f9a9191a7b',
})
GO_FIX4_NEW += ['cmd/coordinator/multi_finalize_test.go', 'internal/receiver/finalize.go', 'internal/receiver/finalize_test.go']
# demo-f2: the S2 dispatch saturation break and checkpoint throttle ported to the
# multi-receiver loop. Exact paths and source identities; both flags default off.
MULTI_F2_PATHS = {"cmd/coordinator/multi.go", "cmd/coordinator/multi_f2.go", "cmd/coordinator/multi_f2_equivalence_test.go"}
GO_FIX4_PINS.update({
    'cmd/coordinator/multi.go': 'd5f2b21f6418bb540d38fcc5bd5f8cee2c319372156bf31296a64bb0f072fa8c',
    'cmd/coordinator/multi_f2.go': 'dcd6e6072107874587b60991a6e5fd9bc907c54cb9f4eb637e610e3d67d2076d',
    'cmd/coordinator/multi_f2_equivalence_test.go': '82fc846f1e97a58b4b05a4bf7e4e4219d213c8686215f8f1a4c6054d39240dce',
})
GO_FIX4_NEW += ['cmd/coordinator/multi_f2.go', 'cmd/coordinator/multi_f2_equivalence_test.go']

def allowed_source_changes(rows, repo):
    for row in rows:
        if len(row) != 2:
            return False
        status, name = row
        if name in SESSION_SOURCE_PATHS:
            if status != ("M" if name in SESSION_EXISTING_PATHS else "A"):
                return False
        elif name in GO_FIX4_PINS:
            if status != ("A" if name in GO_FIX4_NEW else "M"):
                return False
        elif not (status == "A" and name.startswith(PREFIX)
                  and name[len(PREFIX):] in ALLOWED):
            return False
    return all((repo / name).is_file()
               and hashlib.sha256((repo / name).read_bytes()).hexdigest() == digest
               for name, digest in GO_FIX4_PINS.items() if name not in SESSION_SOURCE_PATHS)

WINDOWS_PINVOKE_EXPORTS = {
    "CreateProcessW", "InitializeProcThreadAttributeList", "UpdateProcThreadAttribute",
    "DeleteProcThreadAttributeList", "SetHandleInformation", "WaitForSingleObject",
    "TerminateProcess", "CloseHandle", "GetProcessTimes", "QueryFullProcessImageNameW",
    "OpenProcess", "CreateFileW",
}


def publication_scanner_identity(source):
    # Preserve every source line except the two explicitly authorized output adapters.
    # ROOT_FILES exchanges PUBLISH.md for404.html; the builder copies that new asset.
    lines, spans = source.splitlines(keepends=True), []
    for node in ast.parse(source).body:
        permitted = isinstance(node, ast.FunctionDef) and node.name == "_build_site_locked"
        permitted |= isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "ROOT_FILES" for target in node.targets)
        if permitted:
            spans.append((node.lineno - 1, node.end_lineno))
    if len(spans) != 2:
        return None
    for start, end in reversed(spans):
        lines[start:end] = ["# AUTHORIZED_STATIC_OUTPUT_ADAPTER\n"]
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def git(repo, *args, permitted=(0,)):
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                            check=False, timeout=30)
    if result.returncode not in permitted:
        raise RuntimeError("local Git metadata operation failed")
    return result.returncode, result.stdout.decode("utf-8", errors="strict")


def strings(node):
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant)
            and isinstance(n.value, str)]


def function(tree, name, owner=None):
    scope = tree.body
    if owner:
        scope = next(n.body for n in scope if isinstance(n, ast.ClassDef) and n.name == owner)
    return next(n for n in scope if isinstance(n, ast.FunctionDef) and n.name == name)


def call_lines(node, name):
    return sorted(n.lineno for n in ast.walk(node) if isinstance(n, ast.Call)
                  and ast.unparse(n.func) == name)


def static_scan_rejects_before_promotion(node):
    """Require the actual stage scan's immediate, unconditional failure branch."""
    scans, promotions = call_lines(node, "scan_site"), call_lines(node, "os.rename")
    if len(scans) != 1 or not promotions:
        return False
    for owner in ast.walk(node):
        if not isinstance(owner, (ast.FunctionDef, ast.Try)) or getattr(owner, "handlers", []):
            continue
        for first, guard in zip(owner.body, owner.body[1:]):
            if not (isinstance(first, ast.Assign) and len(first.targets) == 1
                    and ast.unparse(first.targets[0]) == "report"
                    and ast.unparse(first.value) == "scan_site(stage)"
                    and isinstance(guard, ast.If)
                    and ast.unparse(guard.test) == "report['exit_code'] != 0"
                    and not guard.orelse and len(guard.body) == 2):
                continue
            failure_flag, rejection = guard.body
            if not (isinstance(failure_flag, ast.Assign) and len(failure_flag.targets) == 1
                    and ast.unparse(failure_flag.targets[0]) == "report['deployable_artifact_created']"
                    and isinstance(failure_flag.value, ast.Constant) and failure_flag.value.value is False
                    and isinstance(rejection, ast.Raise) and isinstance(rejection.exc, ast.Call)
                    and ast.unparse(rejection.exc.func) == "SiteError"
                    and any(keyword.arg == "scan_report" and ast.unparse(keyword.value) == "report"
                            for keyword in rejection.exc.keywords)):
                continue
            if scans[0] < guard.lineno <= rejection.lineno < min(promotions):
                return True
    return False


def powershell_function(source, name):
    """Select one top-level PowerShell function; never invoke or dot-source it."""
    headers = list(re.finditer(r"(?m)^function\s+([A-Za-z][A-Za-z0-9-]*)\s*\(", source))
    selected = next((i for i, match in enumerate(headers) if match[1] == name), None)
    if selected is None:
        raise RuntimeError("required Windows helper function missing")
    start = headers[selected].start()
    end = headers[selected + 1].start() if selected + 1 < len(headers) else len(source)
    return source[start:end]


def windows_pinvokes(source):
    """Extract DLL/export identities, including an explicit EntryPoint alias."""
    pattern = (r'\[(?:System\.Runtime\.InteropServices\.)?DllImport\(\s*"([^"\r\n]+)"'
               r'([^\]]*)\)\]\s*(?:\[return:[^\]]*\]\s*)?'
               r'(?:(?:public|private|internal|static|unsafe)\s+)*extern\s+'
               r'[A-Za-z_][A-Za-z0-9_.<>]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(')
    rows = []
    for match in re.finditer(pattern, source):
        alias = re.search(r'EntryPoint\s*=\s*"([A-Za-z_][A-Za-z0-9_]*)"', match[2])
        rows.append({"dll": match[1].lower(), "export": alias[1] if alias else match[3]})
    # Any declaration the parser cannot account for prevents an allowlist PASS.
    count = len(re.findall(r"\bDllImport\s*\(", source))
    return rows, count


def native_constants(source):
    return {match[1]: int(match[2], 0) for match in re.finditer(
        r"\bconst\s+(?:u?int|u?long)\s+([A-Z][A-Z0-9_]*)\s*=\s*(0x[0-9A-Fa-f]+|[0-9]+)[uUlL]*\s*;", source)}


def native_method(source, name):
    """Extract a C# method body with balanced braces, ignoring quoted braces."""
    header = re.search(r"\b(?:public|private|internal)\s+(?:static\s+)?[A-Za-z_][A-Za-z0-9_.<>]*\s+"
                       + re.escape(name) + r"\s*\([^;{}]*\)\s*\{", source)
    if header is None:
        raise RuntimeError("required native Windows helper method missing")
    start = header.end() - 1
    depth, quote, escaped, line_comment, block_comment = 0, None, False, False, False
    for position in range(start, len(source)):
        char = source[position]
        if line_comment:
            if char == "\n":
                line_comment = False
            continue
        if block_comment:
            if source[position:position + 2] == "*/":
                block_comment = False
            continue
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if source[position:position + 2] == "//":
            line_comment = True
        elif source[position:position + 2] == "/*":
            block_comment = True
        elif char in ("'", '"'):
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[start:position + 1]
    raise RuntimeError("unterminated native Windows helper method")


def windows_forbidden_cmdlets(source, main_tree):
    # Negative tests may name these strings; inspect runtime helper and all
    # main-module literals, including READONLY_WINDOWS and encoded commands.
    tokens = ("Get" + "-CimInstance", "Invoke" + "-CimMethod", "Get" + "-WmiObject",
              "Get" + "-NetTCPConnection", "Start" + "-Process", "Set" + "-Acl")
    pattern = r"(?i)(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(t) for t in tokens) + r")(?![A-Za-z0-9_-])"
    return (re.findall(pattern, source)
            + [hit for value in strings(main_tree) for hit in re.findall(pattern, value)])


def entropy(value):
    if not value:
        return 0.0
    return -sum((count / len(value)) * math.log2(count / len(value))
                for count in collections.Counter(value).values())


def placeholder(value):
    low = value.lower()
    return (low in {"", "dev-secret", "secret", "password", "identity-secret", "private-secret"}
            or any(word in low for word in ("placeholder", "example", "offline-marker",
                                           "test-secret", "changeme", "replace-me", "fill_me"))
            or low.startswith(("test-", "demo-", "<", "${", "{{"))
            or entropy(value) < 2.5)


def scan_source(relative, text):
    """Return filenames/line numbers/kinds only, never matched material."""
    hits = []
    def hit(kind, offset):
        hits.append({"file": relative, "line": text.count("\n", 0, offset) + 1,
                     "kind": kind, "detail": "REDACTED"})
    begin = "-----BEGIN " + r"((?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    end = r"-----END \1-----"
    for match in re.finditer(begin + r"\s*([A-Za-z0-9+/=\s]+?)\s*" + end, text):
        body = re.sub(r"\s+", "", match[2])
        try:
            decoded = base64.b64decode(body, validate=True)
        except ValueError:
            continue
        if len(decoded) >= 48 and entropy(body) >= 2.5:
            hit("INLINE_PRIVATE_PEM", match.start())
    key_name = r"(?:private_key|data_key|session_key|secret|password|auth_token|access_token)"
    for match in re.finditer(r'["\'](' + key_name + r')["\']\s*:\s*["\']([^"\'\r\n]+)["\']', text, re.I):
        value = match[2]
        if len(value) >= 20 and not placeholder(value):
            hit("CREDENTIAL_JSON_LITERAL", match.start())
    for match in re.finditer(r"[a-z][a-z0-9+.-]*://([^\s/@:]+):([^\s/@]+)@([^\s/'\"<>]+)", text, re.I):
        password, host = match[2], match[3].lower()
        sample_host = any(x in host for x in ("localhost", "127.0.0.1", "example", ".invalid", "192.0.2.", "198.51.100.", "203.0.113."))
        if not placeholder(password) and not (sample_host and password.lower() in {"password", "secret", "tester"}):
            hit("CREDENTIAL_URL", match.start())
    # Construct the unsafe option pattern so the checker is not its own match.
    unsafe = "Strict" + "HostKeyChecking" + r"\s*(?:=|\s)\s*(?:no|accept-new)\b"
    for match in re.finditer(unsafe, text, re.I):
        line = text[:match.start()].count("\n") + 1
        context = text.splitlines()[line - 1]
        if (Path(relative).name.startswith("test") or relative.endswith("_test.go")) and any(
                token in context.lower() for token in ("fixture", "marker", "reject", "assert", "placeholder")):
            continue
        hit("INSECURE_HOST_KEY_OPTION", match.start())
    return hits


def unreadable_private_name(path):
    name = path.name.lower()
    return (name.startswith(("id_rsa", "id_ed25519", "known_hosts"))
            or name.endswith((".key", ".pem", ".pfx", ".p12", ".private.json"))
            or (path.suffix.lower() not in {".go", ".py", ".ps1", ".sh", ".md"}
                and re.search(r"(?:^|[-_.])secret(?:[-_.]|$)", name) is not None))


ROUND6_VENDOR_PINS = {'internal/transferctl/consoleui/assets/vendor/three/LICENSE': '8b378ebe60e2fe500158cb0ac71cb5e8b7d92953c2abcc63a0eb90499653b5bc', 'internal/transferctl/consoleui/assets/vendor/three/SHA256SUMS': 'f24f6313b080be0f9d598424393109094def92c513456063885aed67a5d9f7f8', 'internal/transferctl/consoleui/assets/vendor/three/three.core.js': '9edde002b066a9a05676a6127f67735b62baf399bdea529f2f7e31657da769e6', 'internal/transferctl/consoleui/assets/vendor/three/three.module.js': '9052042d676cb0fdc1ddfefe193053f34b7ac0513a616fdac4535d49987812ea'}
ROUND6_ASSET_BASE_BYTES = {'internal/transferctl/consoleui/assets/app.js': 64781, 'internal/transferctl/consoleui/assets/session-catalog.css': 4774, 'internal/transferctl/consoleui/assets/session-catalog.js': 2769, 'internal/transferctl/consoleui/assets/session-public-replay.js': 8335, 'internal/transferctl/consoleui/assets/session-topology-model.js': 13278, 'internal/transferctl/consoleui/assets/session-topology.css': 9159, 'internal/transferctl/consoleui/assets/session-topology.js': 49255, 'internal/transferctl/consoleui/assets/session-view-model.js': 9969, 'internal/transferctl/consoleui/assets/session.css': 31486, 'internal/transferctl/consoleui/assets/session.js': 76352, 'internal/transferctl/consoleui/assets/styles.css': 26148}

def javascript_member(source, name):
    """Select one formatted top-level class method for implementation assertions."""
    match = re.search(r"^  " + re.escape(name) + r"\([^\n]*\) \{.*?(?=^  [A-Za-z_$][\w$]*\(|^})", source, re.M | re.S)
    return match[0] if match else ""


def javascript_local_arrow(source, name):
    match = re.search(r"^  const " + re.escape(name) + r" = [^\n]*=> \{.*?^  \};", source, re.M | re.S)
    return match[0] if match else ""


def main():
    repo = Path(__file__).resolve().parents[2]
    demo = repo / PREFIX
    checks, findings, skipped = [], [], []
    report = {"schema": "demo-source-static-v1", "utc": dt.datetime.now(dt.timezone.utc).isoformat(),
              "server_operations": False, "ssh_executed": False, "private_files_read": False}
    def check(identifier, condition, evidence):
        checks.append({"id": identifier, "status": "PASS" if condition else "FAIL", "evidence": evidence})
        if not condition:
            raise RuntimeError("source check failed: " + identifier)
    try:
        _, branch = git(repo, "symbolic-ref", "--short", "HEAD")
        check("S01-branch", branch.strip() == "feature/demo-deploy", "Required local feature branch")
        code, _ = git(repo, "merge-base", "--is-ancestor", BASE, "HEAD", permitted=(0, 1))
        check("S02-base-ancestor", code == 0, "HEAD descends from approved base " + BASE)
        code, upstream = git(repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}", permitted=(0, 128))
        check("S03-no-upstream", code != 0 and not upstream.strip(), "No branch upstream configured")
        _, index = git(repo, "diff", "--cached", "--name-only")
        check("S04-index-clean", not index.strip(), "Git index has no staged changes")
        _, changed = git(repo, "-c", "core.quotepath=false", "diff", "--name-status", BASE, "--")
        rows = [line.split("\t") for line in changed.splitlines()]
        check("S05-authorized-source-scope", allowed_source_changes(rows, repo),
              "Pinned fix4/fix4b originals except explicitly authorized existing session/root-ignore paths; exact new session/public-replay/fixture/demo allowlists; all other original paths remain frozen")
        _, untracked = git(repo, "ls-files", "--others", "--exclude-standard", "-z")
        new_names = [name for name in untracked.split("\0") if name]
        check("S06-new-file-scope", all(name in GO_FIX4_NEW or name in SESSION_SOURCE_PATHS or (name.startswith(PREFIX) and name[len(PREFIX):] in ALLOWED) for name in new_names),
              "Only exact session/public-replay/fixture sources, allowlisted demo files and historical pinned Go tests may be untracked; no spec file")
        _, tracked = git(repo, "ls-files", "-z")
        names = sorted(set(name for name in tracked.split("\0") if name) | set(new_names))
        scanned = 0
        coverage = {"tracked_and_new_paths": len(names), "text_files_scanned": 0,
                    "binary_files_not_scanned": 0, "generated_files_not_read": 0,
                    "private_filename_metadata_blocks": 0, "other_metadata_blocks": 0,
                    "encoding_blocks": 0, "max_file_bytes": MAX_SCAN_BYTES}
        for name in names:
            path = repo / name
            if any(part == "dist" or part.startswith(".dist-build.") for part in Path(name).parts):
                skipped.append({"file": name, "reason": "GENERATED_PACKAGE_NOT_READ"})
                coverage["generated_files_not_read"] += 1
                continue
            if unreadable_private_name(path):
                findings.append({"file": name, "line": None,
                                 "kind": "PRIVATE_FILENAME_METADATA_BLOCK_NOT_READ", "detail": "REDACTED"})
                coverage["private_filename_metadata_blocks"] += 1
                continue
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_SCAN_BYTES:
                findings.append({"file": name, "line": None,
                                 "kind": "NONREGULAR_OR_OVERSIZE_METADATA_BLOCK_NOT_READ", "detail": "REDACTED"})
                coverage["other_metadata_blocks"] += 1
                continue
            raw = path.read_bytes()
            if len(raw) > MAX_SCAN_BYTES:
                findings.append({"file": name, "line": None,
                                 "kind": "FILE_GREW_BEYOND_SCAN_BOUND", "detail": "REDACTED"})
                coverage["other_metadata_blocks"] += 1
                continue
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                encoding = "utf-16"
            elif b"\x00" in raw:
                skipped.append({"file": name, "reason": "BINARY_NUL_DETECTED_CONTENT_NOT_TEXT_SCANNED"})
                coverage["binary_files_not_scanned"] += 1
                continue
            else:
                encoding = "utf-8-sig"
            try:
                text = raw.decode(encoding)
            except UnicodeDecodeError:
                findings.append({"file": name, "line": None,
                                 "kind": "UNSUPPORTED_TEXT_ENCODING_BLOCK", "detail": "REDACTED"})
                coverage["encoding_blocks"] += 1
                continue
            scanned += 1
            findings.extend(scan_source(name, text))
        coverage["text_files_scanned"] = scanned
        report["scan_coverage"] = coverage
        check("S07-redacted-source-scan", not findings,
              "Scanned all %d bounded regular text files regardless of filename/suffix; %d binary and %d generated exclusions explicitly reported; metadata/encoding blocks fail" %
              (scanned, coverage["binary_files_not_scanned"], coverage["generated_files_not_read"]))
        main_source = (demo / "demo.py").read_text(encoding="utf-8")
        linux_source = (demo / "remote_linux.py").read_text(encoding="utf-8")
        windows = (demo / "remote_windows.ps1").read_text(encoding="utf-8")
        tree, linux = ast.parse(main_source), ast.parse(linux_source)
        opts = strings(function(tree, "options", "SSHTransport"))
        check("S08-pinned-SSH-options", all(value in opts for value in (
            "StrictHostKeyChecking=yes", "BatchMode=yes", "IdentitiesOnly=yes", "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no", "ForwardAgent=no", "UpdateHostKeys=no", "GlobalKnownHostsFile=/dev/null"))
            and any(v.startswith("UserKnownHostsFile=") for v in opts) and any(v.startswith("IdentityFile=") for v in opts),
            "Strict explicit public-identity SSH options, no password/agent forwarding or key updates")
        selector = function(tree, "__init__", "SSHTransport")
        transport_execute = function(tree, "execute", "SSHTransport")
        transport_result = function(tree, "execute_result", "SSHTransport")
        check("S09-public-key-selector", ".pub" in strings(selector)
              and "SSH_AUTH_SOCK" in strings(transport_result)
              and bool(call_lines(transport_execute, "self.execute_result")),
              "Only public .pub selector; status-preserving transport requires existing SSH agent and compatibility wrapper delegates to it")
        builders = [function(tree, name) for name in ("sender_argv", "receiver_argv", "agent_argv", "coordinator_argv")]
        check("S10-secret-file-argv", all("dev-secret" not in strings(node) and "-secret" not in strings(node) for node in builders)
              and "-secret-file" in strings(builders[0]) and "-secret-file" in strings(builders[1]),
              "Builders pass secret file paths and never an inline demo secret value")
        run = function(tree, "run", "Demo")
        sender = function(tree, "sender_argv")
        check("S11-local-sender-NATS", "http://127.0.0.1:" in strings(function(tree, "coordinator_argv"))
              and "127.0.0.1:" in strings(sender) and "127.0.0.1" in strings(run)
              and "nats://127.0.0.1:" in strings(run), "Sender/NATS listener and URL builders use loopback")
        keygen = function(tree, "keygen", "Demo")
        fetch = function(tree, "fetch", "Demo")
        check("S12-public-only-keygen-download", "keygen" in strings(keygen)
              and ".public.json" in strings(keygen) and ".public.json" in strings(fetch)
              and not any(".private" in value for value in strings(fetch)),
              "Receiver keys generated on host; download allowlist contains public ring and evidence only")
        push = function(tree, "push", "Demo")
        require_push = function(tree, "require_push", "Demo")
        remote = function(tree, "remote", "Demo")
        remote_execution = (call_lines(remote, "spec.loader.exec_module")
                            + call_lines(remote, "self.local.dispatch")
                            + call_lines(remote, "self.transport.execute_result"))
        check("S13-bootstrap-before-helper", bool(call_lines(push, "self.bootstrap_hashes"))
              and max(call_lines(push, "self.bootstrap_hashes")) < min(call_lines(push, "self.verify_files"))
              and max(call_lines(require_push, "self.bootstrap_hashes")) < min(call_lines(require_push, "self.verify_files"))
              and bool(remote_execution) and max(call_lines(remote, "self.bootstrap_hashes")) < min(remote_execution),
              "Trusted inline SHA bootstrap precedes helper verification and every import/helper execution")
        automation = "\n".join((main_source, linux_source, windows)).lower()
        forbidden = ("new-netfirewallrule", "set-netfirewallrule", "remove-netfirewallrule",
                     "start-service sshd", "set-service", "ufw ", "firewall-cmd", "ssh-keyscan", "ssh-keygen ")
        check("S14-no-host-reconfiguration", not any(value in automation for value in forbidden),
              "Runtime sources contain no firewall/SSH-service installation or automatic host-key collection")
        stop = ast.unparse(function(linux, "stop"))
        ownership = ast.unparse(function(linux, "owned_process"))
        check("S15-owned-linux-stop", "os.pidfd_open" in stop and "signal.pidfd_send_signal" in stop
              and "owned_process" in stop and all(value in ownership for value in ("ROLES", "start_ticks", "workdir", "cwd", "exe")),
              "Linux role allowlist and immutable PID identity are checked before pidfd signal")
        win_stop = powershell_function(windows, "Invoke-DemoStop")
        check("S16-owned-windows-stop", "Get-OwnedProcess" in win_stop
              and "$owned.process" in win_stop and "Test-DemoIdentity" in win_stop
              and ".Identity()" in win_stop and ".TerminateAndWait(10000)" in win_stop
              and win_stop.index("Test-DemoIdentity") < win_stop.index(".TerminateAndWait(10000)")
              and "$DemoRoles.ContainsKey($Role)" in windows,
              "Windows stop keeps one native process handle, rechecks saved FILETIME/executable identity before termination")
        build = (demo / "build.sh").read_text(encoding="utf-8")
        check("S17-offline-build", all(value in build for value in (
            "feature/demo-deploy", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "CGO_ENABLED=0",
            "GOARCH=amd64", "-trimpath", "build-info.txt", "SHA256SUMS", "go build -mod=readonly",
            "internal/transferctl/consoleui/assets", "embedded_console_assets_clean=true"))
              and build.count("status --porcelain --untracked-files=normal") == 2,
              "Pinned branch, cached local build, seven commands/two targets and build identity/manifest")
        check("S18-code-compiles-in-memory", all(compile((demo / name).read_bytes(), str(demo / name), "exec")
              for name in ALLOWED if name.endswith(".py")), "All demo Python sources compiled in memory; no product import or entry point run")
        check("S19-windows-no-job-bound-or-WMI-cmdlets", not windows_forbidden_cmdlets(windows, tree),
              "No prohibited Windows process/WMI/CIM/TCP/ACL writer cmdlet in runtime helper or main command/READONLY literals; tests are not executed")
        imports, declaration_count = windows_pinvokes(windows)
        check("S20-exact-kernel32-PInvoke-allowlist", len(imports) == declaration_count == 12
              and {entry["export"] for entry in imports} == WINDOWS_PINVOKE_EXPORTS
              and all(entry["dll"] == "kernel32.dll" for entry in imports),
              "Exactly twelve authorized kernel32 exports including constrained CreateFileW; no additional DLL/import or duplicate/unknown declaration")
        constants = native_constants(windows)
        flags = {"CREATE_BREAKAWAY_FROM_JOB": 0x01000000, "CREATE_NO_WINDOW": 0x08000000,
                 "EXTENDED_STARTUPINFO_PRESENT": 0x00080000, "STARTF_USESTDHANDLES": 0x00000100}
        check("S21-windows-breakaway-and-no-fallback", all(constants.get(name) == value for name, value in flags.items())
              and re.search(r"CREATE_BREAKAWAY_FROM_JOB\s*\|\s*CREATE_NO_WINDOW\s*\|\s*EXTENDED_STARTUPINFO_PRESENT", windows) is not None
              and "job breakaway not permitted" in windows and "CreateProcessW" in windows
              and re.search(r"(?:Diagnostics\.)?Process\.Start\s*\(", windows) is None,
              "Explicit reviewed creation flags and ERROR_ACCESS_DENIED failure; no job-bound cmdlet fallback is permitted")
        arrays = re.findall(r"(?:new\s+(?:IntPtr\s*\[\s*\]|\[\s*\])\s*|IntPtr\s*\[\s*\]\s+\w+\s*=\s*)\{([^{}]+)\}", windows)
        three_handle_list = any(len([value.strip() for value in body.split(",") if value.strip()]) == 3 for body in arrays)
        check("S22-windows-exact-three-handle-list", three_handle_list
              and "STARTUPINFOEX" in windows and "PROC_THREAD_ATTRIBUTE_HANDLE_LIST" in windows
              and "UpdateProcThreadAttribute" in windows and "SetHandleInformation" in windows
              and "STARTF_USESTDHANDLES" in windows and all(name in windows for name in ("hStdInput", "hStdOutput", "hStdError"))
              and constants.get("PROC_THREAD_ATTRIBUTE_HANDLE_LIST") == 0x00020002
              and constants.get("HANDLE_FLAG_INHERIT") == 0x00000001
              and re.search(r"(?:3\s*\*\s*IntPtr\.Size|IntPtr\.Size\s*\*\s*3)", windows) is not None
              and re.search(r"Kernel\.CreateProcessW\s*\(\s*exe\s*,\s*new\s+StringBuilder\(commandLine\)\s*,\s*IntPtr.Zero\s*,\s*IntPtr.Zero\s*,\s*true\s*,\s*flags", windows) is not None,
              "STARTUPINFOEX handle-list storage is exactly three stdin/stdout/stderr handles, excluding SSH pipes")
        null_input = native_method(windows, "OpenNullInput")
        role_log = native_method(windows, "OpenRoleLog")
        standards = windows.split("public sealed class StandardHandles", 1)[1].split("public static class ProcessApi", 1)[0]
        standards_open = native_method(standards, "Open")
        security_attributes = native_method(standards, "InheritableSecurity")
        file_constants = {"GENERIC_READ": 0x80000000, "GENERIC_WRITE": 0x40000000,
                          "FILE_SHARE_READ": 0x1, "CREATE_NEW": 0x1, "OPEN_EXISTING": 0x3,
                          "FILE_FLAG_OPEN_REPARSE_POINT": 0x00200000}
        check("S23-windows-new-logs-and-null-stdin", all(constants.get(name) == value for name, value in file_constants.items())
              and re.search(r'Kernel\.CreateFileW\s*\(\s*"NUL"\s*,\s*GENERIC_READ\s*,\s*FILE_SHARE_READ\s*,\s*ref\s+attributes\s*,\s*OPEN_EXISTING\s*,\s*0\s*,\s*IntPtr.Zero\s*\)', null_input) is not None
              and re.search(r"Kernel\.CreateFileW\s*\(\s*path\s*,\s*GENERIC_WRITE\s*,\s*FILE_SHARE_READ\s*,\s*ref\s+attributes\s*,\s*CREATE_NEW\s*,\s*FILE_FLAG_OPEN_REPARSE_POINT\s*,\s*IntPtr.Zero\s*\)", role_log) is not None
              and standards_open.count("OpenNullInput()") == 1 and standards_open.count("OpenRoleLog(") == 2
              and 'OpenRoleLog(stdoutPath, "stdout")' in standards_open
              and 'OpenRoleLog(stderrPath, "stderr")' in standards_open
              and "bInheritHandle = true" in security_attributes
              and "SafeFileHandle" in standards and "handles.Dispose()" in standards_open
              and "handle.Dispose()" in null_input and "handle.Dispose()" in role_log
              and all("InheritableSecurity()" in body for body in (null_input, role_log))
              and not any(value in windows for value in ("Remove-Item", "FileMode.Append", "FileMode.Create,", "FILE_FLAG_DELETE_ON_CLOSE"))
              and re.search(r"\bFile\s*\.\s*Delete\s*\(", windows) is None
              and not any("NotSupportedException" in body for body in (null_input, role_log))
              and "DeleteProcThreadAttributeList" in windows and "CloseHandle" in windows,
              "Only fixed NUL read/open-existing plus two exclusive role logs write/create-new/read-share/reparse-open; inherited SafeFileHandles close on failure and logs are preserved")
        null_path = re.findall(r"if\s*\(\s*\w+\s*==\s*(?:87|ERROR_INVALID_PARAMETER)\s*\)\s*(?:\{\s*)?return\s+null\s*;", windows)
        check("S24-windows-only-87-means-absent", len(null_path) == 1
              and len(re.findall(r"\breturn\s+null\s*;", windows)) == 1
              and constants.get("PROCESS_QUERY_LIMITED_INFORMATION") == 0x1000
              and constants.get("SYNCHRONIZE") == 0x100000
              and constants.get("PROCESS_TERMINATE") == 0x0001
              and re.search(r"PROCESS_QUERY_LIMITED_INFORMATION\s*\|\s*SYNCHRONIZE", windows) is not None
              and re.search(r"if\s*\(\s*forStop\s*\)\s*rights\s*\|=\s*PROCESS_TERMINATE", windows) is not None
              and "PROCESS_ALL_ACCESS" not in windows,
              "Only error87 returns an absent native process; query/synchronize/terminate use reviewed minimum access masks")
        identity = powershell_function(windows, "Test-DemoIdentity")
        check("S25-windows-raw-FILETIME-identity", "creation_filetime" in windows
              and "creation_filetime" in identity and ".pid" in identity and ".exe" in identity
              and "GetProcessTimes" in windows and "QueryFullProcessImageNameW" in windows
              and "command_line" not in windows,
              "Saved identity uses PID, raw creation FILETIME and executable; no WMI command-line field")
        readonly_windows = next(ast.literal_eval(node.value) for node in tree.body
                                if isinstance(node, ast.Assign) and len(node.targets) == 1
                                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "READONLY_WINDOWS")
        win_check = powershell_function(windows, "Invoke-DemoCheck")
        check("S26-windows-registry-and-all-TCP-listeners", all(all(value in body for value in (
              "OSVersion.Platform", "Win32NT", "ProductName", "Get-ItemProperty", "GetActiveTcpListeners"))
              for body in (readonly_windows, win_check)),
              "Both Windows prechecks use platform/registry OS identity and IPv4/IPv6 active TCP listener enumeration")
        win_start = powershell_function(windows, "Invoke-DemoStart")
        native_launch = native_method(windows, "Launch")
        standard_open_position = win_start.find("Open-DemoStandardHandles")
        launch_position = win_start.find("ProcessApi]::Launch")
        child_checks_before = win_start[:standard_open_position]
        child_checks_after = win_start[standard_open_position:launch_position]
        check("S27-windows-owned-start-cleanup", "ProcessApi]::Launch" in win_start
              and ".Identity()" in win_start and ".IsAlive()" in win_start
              and ".TerminateAndWait(10000)" in win_start
              and win_start.index(".IsAlive()") < win_start.index("Write-DemoReceipt")
              and "OpenProcess" not in win_start and "Kernel.CloseHandle(rawThread)" in native_launch
              and "rawThread = information.hThread" in native_launch
              and standard_open_position >= 0 and standard_open_position < launch_position
              and all('Get-DemoChild $Base "$role.' + suffix + '"' in child_checks_before for suffix in ("stdout.log", "stderr.log"))
              and all('Get-DemoChild $Base "$role.' + suffix + '" $true' in child_checks_after for suffix in ("stdout.log", "stderr.log"))
              and "$standard.Dispose()" in win_start and "standard.Dispose()" in native_launch,
              "Startup rechecks both role paths around native exclusive creation; holds one hProcess, checks alive before PID receipt and cleans that handle/standard handles after failure")
        commandline = powershell_function(windows, "Get-DemoCommandLine")
        check("S28-windows-CRT-commandline", "Get-DemoCommandLine $exe $argv" in win_start
              and re.search(r"Convert-DemoArg\s+\$Exe\b", commandline, re.I) is not None
              and re.search(r"foreach\s*\(\s*\$value\s+in\s+\$Argv\s*\)", commandline, re.I) is not None
              and re.search(r"Convert-DemoArg\s+\$value\b", commandline, re.I) is not None
              and "Kernel.CreateProcessW(exe, new StringBuilder(commandLine)" in windows,
              "CreateProcess application is validated exe; command line quotes exe and each argument with existing CRT quoting")
        acl_writer = powershell_function(windows, "Set-PrivateAcl")
        acl_reader = powershell_function(windows, "Assert-PrivateAcl")
        acl_receipt = powershell_function(windows, "Write-DemoReceipt")
        acl_keygen = powershell_function(windows, "Invoke-DemoKeygen")
        acl_verify = powershell_function(windows, "Invoke-DemoVerify")
        forbidden_acl_writes = (r"\bGet-Acl\b", r"\bSet-Acl\b", r"\bicacls(?:\.exe)?\b",
                                r"\.\s*(?:SetAuditRuleProtection|AddAuditRule|SetAuditRule|RemoveAuditRule\w*|PurgeAuditRules|SetGroup|SetSecurityDescriptorBinaryForm|SetSecurityDescriptorSddlForm)\s*\(",
                                r"AccessControlSections\s*\]\s*::\s*(?:Audit|All)\b")
        check("S29-windows-fresh-owner-DACL-only", all(value in acl_writer for value in (
              "$item = Get-Item -LiteralPath $Path -Force",
              "[Security.AccessControl.DirectorySecurity]::new()", "[Security.AccessControl.FileSecurity]::new()",
              "$security.SetOwner([Security.Principal.SecurityIdentifier]::new($DemoSid))",
              "$security.SetAccessRuleProtection($true, $false)", "@($DemoSid,'S-1-5-18')",
              "FileSystemRights]::FullControl", "InheritanceFlags]::ContainerInherit",
              "InheritanceFlags]::ObjectInherit", "InheritanceFlags]::None",
              "PropagationFlags]::None", "AccessControlType]::Allow",
              "$security.AddAccessRule($rule)", "$item.SetAccessControl($security)", "Assert-PrivateAcl $Path"))
              and not any(re.search(pattern, acl_writer, re.I) for pattern in forbidden_acl_writes)
              and "Get-Acl -LiteralPath $Path" in acl_reader
              and acl_writer.index("$item.SetAccessControl($security)") < acl_writer.index("Assert-PrivateAcl $Path")
              and "Assert-NoReparse $Path" in acl_receipt and "Set-PrivateAcl $Path" in acl_receipt
              and acl_receipt.index("Assert-NoReparse $Path") < acl_receipt.index("Set-PrivateAcl $Path")
              and all("Assert-NoReparse $" + value in acl_keygen and "Set-PrivateAcl $" + value in acl_keygen
                      and acl_keygen.index("Assert-NoReparse $" + value) < acl_keygen.index("Set-PrivateAcl $" + value)
                      for value in ("Base", "private", "public"))
              and "Set-PrivateAcl (Get-DemoChild $Base $entry.name)" in acl_verify,
              "Each ACL write uses a fresh FileSecurity/DirectorySecurity descriptor with current owner/protected current-account+SYSTEM DACL only, no audit/SACL/group or descriptor copy; callers validate paths before writing and Get-Acl remains read-only assertion")
        progress = r"\$ProgressPreference\s*=\s*['\"]SilentlyContinue['\"]"
        bootstrap_windows = [value for value in strings(function(tree, "bootstrap_hashes", "Demo"))
                             if "Get-FileHash" in value]
        command_builder = function(tree, "powershell_command")
        windows_header = windows.split("$DemoNativeSource", 1)[0]
        check("S30-windows-progress-and-noninteractive", re.search(progress, windows_header) is not None
              and re.search(progress, readonly_windows) is not None
              and bool(bootstrap_windows) and all(re.search(progress, value) is not None for value in bootstrap_windows)
              and any("-NonInteractive" in value for value in strings(command_builder)),
              "Helper, Windows read-only precheck and SHA bootstrap suppress module progress; every encoded PowerShell command is explicitly noninteractive")
        public_ring = function(tree, "validate_public_ring")
        ring_fields = next(node.value for node in ast.walk(public_ring)
                           if isinstance(node, ast.Assign) and len(node.targets) == 1
                           and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "fields")
        allowed_public_fields = {"key_id", "receiver_id", "public_key", "activated_at", "expires_at", "status"}
        expected_key_guard = ast.parse(
            "not isinstance(key, dict) or not (set(key) == fields or "
            "(set(key) == fields | {'revoked_at'} and key['revoked_at'] == '0001-01-01T00:00:00Z'))",
            mode="eval").body
        check("S31-public-ring-exact-zero-revoked-at", ast.literal_eval(ring_fields) == allowed_public_fields
              and any(isinstance(node, ast.If) and ast.dump(node.test) == ast.dump(expected_key_guard)
                      for node in ast.walk(public_ring))
              and all(value in strings(public_ring) for value in ("active", "key identity/status mismatch",
                                                                  "invalid public key or validity window")),
              "Public records retain the exact six-field schema or add only canonical Go zero-time revoked_at; other fields and nonzero values remain rejected alongside existing identity/key validity checks")
        agent_ids = next(ast.literal_eval(node.value) for node in tree.body
                         if isinstance(node, ast.Assign) and len(node.targets) == 1
                         and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "AGENT_IDS")
        agent_workers = next(ast.literal_eval(node.value) for node in tree.body
                             if isinstance(node, ast.Assign) and len(node.targets) == 1
                             and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "AGENT_WORKERS")
        write_limit = function(tree, "max_receiver_writes")
        receiver = function(tree, "receiver_argv")
        agent = function(tree, "agent_argv")
        expected_limit = ast.parse("len(AGENT_IDS) * AGENT_WORKERS", mode="eval").body
        check("S32-shared-Agent-worker-write-limit", agent_ids == ("a1", "a2", "a3", "a4")
              and type(agent_workers) is int and agent_workers == 2
              and any(isinstance(node, ast.Return) and ast.dump(node.value) == ast.dump(expected_limit)
                      for node in ast.walk(write_limit))
              and "-max-concurrent-writes" in strings(receiver)
              and bool(call_lines(receiver, "max_receiver_writes"))
              and "str(AGENT_WORKERS)" in ast.unparse(agent)
              and any(isinstance(node, ast.For) and isinstance(node.iter, ast.Name)
                      and node.iter.id == "AGENT_IDS" for node in ast.walk(run)),
              "Receiver write admission equals the shared Agent ID count times workers; Agent argv and actual run iteration use those same constants (current 4 x 2)")
        issued_lines = [node.lineno for node in ast.walk(run) if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Subscript)
                                and ast.unparse(target) == "fault['stop_issued_utc']" for target in node.targets)]
        completed_lines = [node.lineno for node in ast.walk(run) if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Subscript)
                                   and ast.unparse(target) == "fault['stop_completed_utc']" for target in node.targets)]
        victim_stops = [node.lineno for node in ast.walk(run) if isinstance(node, ast.Call)
                       and ast.unparse(node.func) == "self.remote" and len(node.args) == 2
                       and isinstance(node.args[0], ast.Name) and node.args[0].id == "victim"
                       and isinstance(node.args[1], ast.Dict)
                       and ast.literal_eval(node.args[1]) == {"op": "stop", "role": "receiver"}]
        finalize_fault = function(tree, "finalize_fault_record")
        terminal_times = function(tree, "parse_lane_terminal_times")
        check("S33-fault-receipt-and-effectiveness-order", len(issued_lines) == len(completed_lines) == len(victim_stops) == 1
              and issued_lines[0] < victim_stops[0] < completed_lines[0]
              and all(value in strings(run) for value in ("completed_chunks", "snapshot_utc", "stop_state",
                    "fault", "fault_effective", "lane_ended_utc", "timing_evidence_errors", "fault_not_effective",
                    "run-receipt.json"))
              and bool(call_lines(run, "parse_lane_terminal_times"))
              and bool(call_lines(run, "finalize_fault_record"))
              and max(call_lines(run, "finalize_fault_record")) < min(call_lines(run, "write_json"))
              and "fault['fault_effective'] is not True" in ast.unparse(run)
              and "terminal > completed" in ast.unparse(finalize_fault)
              and all(value in strings(finalize_fault) for value in ("stop_not_completed", "receiver_was_not_running",
                    "missing_terminal_event", "lane_ended_before_stop_completed", "receiver_stopped_before_lane_ended"))
              and bool(call_lines(terminal_times, "_lane_events"))
              and bool(call_lines(function(tree, "parse_lane_timings"), "_lane_events")),
              "Actual stop is bracketed by issue/completion timestamps; last pre-stop chunk snapshot and strict per-lane terminal events enter the receipt, and only a stopped Receiver whose lane ends later qualifies as an effective fault")
        coordinator = function(tree, "coordinator_argv")
        check("S34-explicit-demo-lane-and-upload-budgets",
              all(pair in ast.unparse(agent) for pair in ("'-upload-dial-timeout', '3s'",
                  "'-upload-response-header-timeout', '10s'", "'-upload-timeout', '20s'"))
              and "'-max-in-flight-per-lane', '3'" in ast.unparse(coordinator)
              and "-http-timeout" not in strings(agent)
              and not any(flag in strings(coordinator) for flag in ("-lease-timeout", "-max-attempts",
                  "-receiver-unreachable-timeout")),
              "Demo explicitly sets lane cap3 and Receiver upload dial/header/total3s/10s/20s, without changing Sender download or trust/attempt/unreachable defaults")
        receiver_source = (repo / "internal/receiver/resources.go").read_text(encoding="utf-8")
        ledger_source = (repo / "internal/receiver/ledger.go").read_text(encoding="utf-8")
        store_source = (repo / "internal/receiver/store.go").read_text(encoding="utf-8")
        check("S35-completed-ledger-budget-and-recovery",
              all(token in receiver_source for token in ("completedLedgerBytes(m)", "max(old, complete)",
                  "bits.Len", "MerkleProof", "json.MarshalIndent(chunk", "json.Marshal(chunk.Nonce)", "math.MaxInt64/3"))
              and "readBoundedShard(s.ledgerPath, s.maxLedgerBytes)" in ledger_source
              and "store.maxLedgerBytes = int64(metadata)" in store_source
              and "3*metadata" in store_source,
              "Completed canonical chunk/proof/nonce/header encoding is budgeted with the old floor; the same bounded value governs recovery and three-copy reservation")
        multi_source = (repo / "cmd/coordinator/multi.go").read_text(encoding="utf-8")
        finalize_source = multi_source.split("func finalizeLane(", 1)[1].split("\nfunc ", 1)[0]
        check("S36-lane-invariant-failure-contained",
              "log.Fatalf" not in finalize_source
              and finalize_source.count("failLaneInvariant(") == 2
              and 'failLane(lane, "runtime_invariant_failed")' in multi_source
              and '"observed_final_file_verified"' in multi_source
              and "persist(lane)" in multi_source,
              "Both final-invariant failures become lane-local failed events/checkpoints without accepting a late receipt or changing the single-receiver path")
        large_tests = ("cmd/coordinator/multi_isolation_integration_test.go",
                       "cmd/coordinator/multi_ledger_integration_test.go")
        check("S37-large-timing-tests-explicit-nonrace",
              all((repo / name).read_text(encoding="utf-8").startswith("//go:build !race\n") for name in large_tests)
              and "func TestMultiReceiverInvariantFailurePersistsWhileOtherLaneVerifies" in
                  (repo / "cmd/coordinator/multi_invariant_test.go").read_text(encoding="utf-8"),
              "Only the two large wall-clock integration files use !race; deterministic lane failure coverage remains in race builds")
        v3_test = (repo / "cmd/coordinator/multi_ledger_integration_test.go").read_text(encoding="utf-8")
        check("S38-v3-encrypted-root-only-matrix",
              all(token in v3_test for token in ("manifest.GenerateV3(", "manifest.AttachKeyEnvelopes(",
                  "manifest.VerificationMerkleRoot", "ReceiverPrivateKeyring:", "ecdh.X25519()"))
              and re.search(r"RequireKeyEnvelope:\s*true", v3_test) is not None,
              "The new three-lane matrix uses encrypted v3 Merkle-root manifests with per-Receiver ephemeral X25519 key envelopes and required Receiver keyring opening")
        _, fix5_head = git(repo, "rev-parse", "HEAD")
        _, fix5_changes = git(repo, "status", "--porcelain", "--untracked-files=no")
        code, _ = git(repo, "merge-base", "--is-ancestor", SESSION_ROUND5_BASE, SESSION_LOCAL_PREP_BASE, permitted=(0, 1))
        _, session_commit_count = git(repo, "rev-list", "--count", SESSION_ROUND5_BASE + ".." + SESSION_LOCAL_PREP_BASE)
        _, session_changed = git(repo, "diff", "--name-status", SESSION_ROUND5_BASE, SESSION_LOCAL_PREP_BASE, "--")
        session_rows = [line.split("\t") for line in session_changed.splitlines()]
        check("S39-session-local-commit-and-protected-scope", code == 0
              and 1 <= int(session_commit_count.strip()) <= 3 and not fix5_changes.strip()
              and all(len(row) == 2 and row[1] in SESSION_ROUND5_PATHS
                      and row[0] == ("A" if row[1] in SESSION_ROUND5_NEW else "M") for row in session_rows),
              "The historical round5 through round5c range5f61380a..e6998964 contains one to three local commits and only its exact reviewed paths; the current tracked tree is clean")
        dist = demo / "dist"
        dist_manifest = (dist / "SHA256SUMS").read_bytes()
        dist_rows = [line.split("  ") for line in dist_manifest.decode("ascii").splitlines()]
        expected_dist = {"build-info.txt"} | {os_name + "/" + role + (".exe" if os_name == "windows" else "")
                        for os_name in ("linux", "windows") for role in ("sender", "receiver", "agent", "coordinator", "receiver-keygen", "agent-keygen", "transferctl")}
        build_info = (dist / "build-info.txt").read_text(encoding="utf-8")
        frozen_windows = (demo / "remote_windows.ps1").read_bytes().replace(
            b"'receiver-keygen.exe','agent-keygen.exe','transferctl.exe')",
            b"'receiver-keygen.exe','agent-keygen.exe')")
        check("S40-session-dist-current-commit-and-Windows-runtime",
              len(dist_rows) == 15 and len({row[1] for row in dist_rows}) == 15
              and {row[1] for row in dist_rows} == expected_dist
              and all(re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                      and not (dist / name).is_symlink()
                      and hashlib.sha256((dist / name).read_bytes()).hexdigest() == digest for digest, name in dist_rows)
              and ("source_commit=" + fix5_head.strip() + "\n") in build_info
              and "build_flags=-mod=readonly -trimpath -buildvcs=false" in build_info
              and "session_metadata_flags=hosts-file,read-only-file\n" in build_info
              and "session_follow_v1=true\n" in build_info
              and hashlib.sha256(frozen_windows).hexdigest() == "26faa2b9bbde09be7485ab3c517b977293c69611129ed8a2a1535e11d80ab367",
              "Fourteen binary hashes plus build-info match the final local commit; Windows runtime bytes differ only by adding transferctl.exe to the verifier binary list")
        enrollment_source = (demo / "enrollment.py").read_text(encoding="utf-8")
        enrollment_tree = ast.parse(enrollment_source)
        check("S41-enrollment-public-envelope", all(name in {n.name for n in enrollment_tree.body if isinstance(n, ast.FunctionDef)}
              for name in ("decode_registration", "compare_scan", "validate_registration_data", "public_key", "atomic_bytes", "config_lock"))
              and "object_pairs_hook=_object" in enrollment_source and "corruption" in enrollment_source
              and "observed != expected" in enrollment_source and "os.replace(temporary, path)" in enrollment_source,
              "Strict duplicate-free public schema, corruption checksum, exact live/OOB key set, lock and atomic configuration replacement")
        enroll_node = function(tree, "enroll")
        order = [call_lines(enroll_node, name) for name in ("enrollment.compare_scan", "enrollment.pin_known_hosts", "context.read_only", "enrollment.update_hosts")]
        check("S42-enrollment-order-and-local-MTU", all(len(lines) == 1 for lines in order)
              and order[0][0] < order[1][0] < order[2][0] < order[3][0]
              and "--target-config" in strings(enroll_node) and "mtu" in strings(enroll_node)
              and "bootstrap-dc.sh" in strings(enroll_node)
              and not any(token in ast.unparse(enroll_node) for token in ("Start-Service", "New-NetFirewallRule", "ufw ")),
              "Exact key comparison precedes pin/login, and hosts update follows the local DC MTU helper; no remote host reconfiguration")
        init_node = function(tree, "__init__", "Demo")
        check("S43-read-only-observation-historical-receipt-exception", "args.command not in {'check', 'dashboard'}" in ast.unparse(init_node)
              and "read_json(previous)['config'] != self.config" in ast.unparse(init_node),
              "Only check and the DC-only observation launcher ignore a base historical push config; transfer mutations keep the original receipt pin")
        scenario_node = function(tree, "run_scenario")
        check("S44-scenario-fresh-runtime-and-fault-receipt", all(value in strings(scenario_node) for value in
              ("SRC", "push", "keygen", "prepare", "start_receivers", "run", "verify", "stop", "collect", "fault_effective", "old_files_removed"))
              and bool(call_lines(scenario_node, "create_scenario_directory"))
              and "finally:" in ast.unparse(scenario_node)
              and "scenario fault_effective=" in strings(scenario_node),
              "Scenario retains the old runtime, uses fresh directories, honors source/SRC, and always attempts owned stop/collect and prints fault effectiveness")
        linux_bootstrap = (demo / "host-bootstrap/linux_bootstrap.py").read_text(encoding="utf-8")
        dc_bootstrap = (demo / "host-bootstrap/dc_bootstrap.py").read_text(encoding="utf-8")
        windows_bootstrap = (demo / "host-bootstrap/bootstrap-windows.ps1").read_text(encoding="utf-8")
        check("S45-local-bootstrap-dry-run-entrypoints", "if args.dry_run:" in linux_bootstrap
              and "if args.dry_run:" in dc_bootstrap and "if ($Preview)" in windows_bootstrap
              and "CAPDEMO1:" in windows_bootstrap,
              "Every local bootstrap has an explicit preview branch, separate from privileged execution")
        check("S46-bootstrap-two-phase-and-Windows-user-policy", "enrollment_verified" in linux_bootstrap
              and "enrollment_verified" in windows_bootstrap
              and "PasswordAuthentication no" in linux_bootstrap and "PasswordAuthentication no" in windows_bootstrap
              and "Set-ExecutionPolicy -Scope CurrentUser" in main_source
              and "Set-ExecutionPolicy -Scope LocalMachine" not in main_source,
              "Local lockdown is enrollment-gated; the only enrollment policy change is the deployment user's CurrentUser policy")
        panel_builder = function(tree, "dashboard_argv")
        panel = function(tree, "dashboard", "Demo")
        panel_helper = function(linux, "checked_dashboard_argv")
        check("S47-dashboard-read-only-file-argv", all(value in strings(panel_builder) for value in
              ("session", "127.0.0.1:8788", "-control-token-file", "session-control-token.txt", "-events",
               "-checkpoint-dir", "-replay", "-receipt-file", "-secret-file"))
              and "dev-secret" not in strings(panel_builder) and "-token" not in strings(panel_builder)
              and not any(value in strings(panel_builder) for value in ("stop", "pause", "retry", "isolate")),
              "Dashboard starts only session with fixed loopback and token/MAC paths, never secret values or control verbs")
        check("S48-dashboard-fixed-owned-role", "checked_dashboard_argv" in ast.unparse(function(linux, "start"))
              and all(value in strings(panel_helper) for value in ("session", "127.0.0.1:8788", "-control-token-file",
                  "session-control-token.txt", "-events", "-checkpoint-dir", "-replay", "-receipt-file"))
              and "-receivers" not in strings(panel_helper) and "is_symlink" in ast.unparse(panel_helper)
              and {0o600, 0o700} <= {node.value for node in ast.walk(panel_helper) if isinstance(node, ast.Constant) and type(node.value) is int}
              and call_lines(function(tree, "stop", "Demo"), "self.dashboard_stop")
              and "host != self.dc" in ast.unparse(function(tree, "remote", "LocalDashboard"))
              and "helper_parent=self.work" in ast.unparse(function(tree, "remote", "LocalDashboard")),
              "A separate strict dashboard argv allowlist preserves existing transfer-role checks and PID identity/pidfd stop")
        adapter = function(tree, "remote", "LocalDashboard")
        token_node = function(tree, "dashboard_token")
        check("S49-dashboard-local-token-and-readiness", "host != self.dc" in ast.unparse(adapter)
              and "self.local.execute" in ast.unparse(adapter)
              and not call_lines(adapter, "self.transport.execute")
              and not call_lines(panel, "self.require_push") and not call_lines(panel, "self.transport.execute")
              and "os.urandom(32)" in ast.unparse(token_node)
              and 0o600 in {node.value for node in ast.walk(token_node) if isinstance(node, ast.Constant) and type(node.value) is int}
              and not any(call_lines(token_node, name) for name in ("path.read_text", "path.read_bytes"))
              and "http://127.0.0.1:8788/api/status" in strings(function(tree, "dashboard_ready"))
              and "401" in ast.unparse(function(tree, "dashboard_ready"))
              and ".dashboard.lock" in strings(function(tree, "main")),
              "Startup contacts only the local DC helper, uses secure owner-only token without reading its value, checks unauthorized API plus owned PID, and has a separate live-observation lock")
        check("S50-demo-explicit-exact-trust-snapshots", "'-trust-snapshot-interval', '2s'" in ast.unparse(coordinator)
              and 'flag.Duration("trust-snapshot-interval", 0,' in (repo / "cmd/coordinator/main.go").read_text(encoding="utf-8")
              and "trustSnapshotInterval > 0" in multi_source,
              "Demo explicitly requests exact two-second observations while Go default zero leaves the existing event stream unchanged")
        scene_runtime = function(tree, "dashboard_runtime", "Demo")
        check("S51-dashboard-scene-binary-pin-and-legacy-capabilities", "target / 'push-receipt.json'" in ast.unparse(scene_runtime)
              and "verified" in strings(scene_runtime) and call_lines(scene_runtime, "check_hashes")
              and "build-info.txt" in strings(scene_runtime)
              and "session_metadata_flags=hosts-file,read-only-file" in strings(scene_runtime)
              and "Legacy session binary: original embedded UI preserved; public OS metadata flags are unavailable. Use a newly pushed scenario for the updated interface." in strings(function(tree, "dashboard_access", "Demo"))
              and "runtime.metadata_flags" in ast.unparse(panel)
              and all(value in strings(adapter) for value in ("start", "status", "stop", "dashboard", "transferctl")),
              "Scene executable is checked against its verified push receipt; SHA-pinned build-info gates new flags; current local helper accepts only owned dashboard lifecycle and preserves legacy binaries")
        check("S52-scenario-live-panel-order-and-persistence", "phase == 'push'" in ast.unparse(scenario_node)
              and "with dashboard_operation(demo.work)" in ast.unparse(scenario_node)
              and "demo.dashboard(session_id=name, live=True)" in ast.unparse(scenario_node)
              and "child.stop(keep_dashboard=True)" in ast.unparse(scenario_node)
              and call_lines(function(tree, "dashboard_stop", "Demo"), "self.dashboard_owner")
              and "process_directory" in strings(function(tree, "dashboard_owner", "Demo")),
              "Live view starts after the fresh scene push and before transfer, keeps running during final stop/collect, and base stop resolves its exact scoped PID owner")
        check("S53-dashboard-fixed-public-metadata-and-future-live-input", "-hosts-file" in strings(panel_builder)
              and "-hosts-file" in strings(panel_helper)
              and "not replay" in ast.unparse(panel_helper)
              and "future dashboard input parent must be private and owned" in strings(panel_helper)
              and "dashboard base must be private and owned" in strings(panel_helper)
              and "--dashboard" in strings(function(tree, "parser")) and "--stop" in strings(function(tree, "parser")),
              "Only exact scenario hosts/receipt and base owner-only token paths are allowed; absent future events/receipt require live mode and private owned parents")
        show = function(tree, "show_dashboard_token")
        terminal = function(tree, "require_token_terminal")
        check("S54-explicit-terminal-only-credential-display", "sys.stdout.isatty()" in ast.unparse(terminal)
              and "if not enabled:" in ast.unparse(show) and call_lines(show, "require_token_terminal")
              and "WARNING: current trusted terminal only; do not record, share or paste this credential into logs." in "\n".join(strings(show))
              and len(call_lines(show, "sys.stdout.write")) == 1
              and not any(call_lines(show, name) for name in ("write_json", "write_file", "print_json", "logger.info"))
              and "show_dashboard_token" not in ast.unparse(function(tree, "collect", "Demo"))
              and "--show-token" in strings(function(tree, "parser")),
              "Token value is read only after explicit opt-in and TTY gate, printed once between warnings, never returned/stored/collected; default returns before reading")
        export_tree = ast.parse((demo / "session_export.py").read_text(encoding="utf-8"))
        export_entry = function(export_tree, "export_session")
        check("S55-local-public-export-entry-and-whitelist", "export-session" in strings(function(tree, "main"))
              and "session_export.export_session" in ast.unparse(function(tree, "main"))
              and "capstone-session-export-v1" in strings(export_tree)
              and all(value in strings(export_tree) for value in ("session-export.json", "SHA256SUMS", "events.jsonl", "manifest.public.json"))
              and not any(isinstance(node, (ast.Import, ast.ImportFrom)) and any(alias.name.split('.')[0] in {"subprocess", "socket", "demo"} for alias in node.names)
                          for node in ast.walk(export_tree))
              and not any(call_lines(export_entry, name) for name in ("base.rglob", "scene.rglob", "os.walk", "self.remote")),
              "Export branch never creates deployment transport; module selects fixed public paths without recursive private-directory scans or process/network imports")
        pointer = function(tree, "dashboard_follow_pointer")
        check("S56-persistent-follow-pointer-and-owned-process-reuse", "capstone-session-follow-v1" in strings(pointer)
              and "session-view-current.json" in strings(pointer) and call_lines(pointer, "enrollment.atomic_bytes")
              and "-follow-dir" in strings(panel_builder) and "-follow-dir" in strings(panel_helper)
              and "options['-follow-dir'] == str(control)" in ast.unparse(panel_helper)
              and "owner.follow_v1" in ast.unparse(panel) and "'reused': True" in ast.unparse(panel)
              and "demo.stop(keep_dashboard=True)" in ast.unparse(scenario_node)
              and "demo.dashboard_is_following() is True" in ast.unparse(scenario_node),
              "Canonical ID-only pointer is atomically updated; owned live process/authentication survives scene changes, with explicit legacy capability gating and no remote role operations")
        check("S57-dashboard-authentication-duration-bounds", "-session-ttl" in strings(panel_builder)
              and "-session-idle-timeout" in strings(panel_builder)
              and call_lines(panel_builder, "dashboard_duration_seconds")
              and 86400 in {node.value for node in ast.walk(function(tree, "dashboard_duration_seconds")) if isinstance(node, ast.Constant) and type(node.value) is int}
              and 86400 in {node.value for node in ast.walk(panel_helper) if isinstance(node, ast.Constant) and type(node.value) is int}
              and "session_follow_v1=true" in strings(scene_runtime),
              "Optional demo auth durations require positive whole s/m/h within24h, current capability marker, and cannot silently change an already running process")
        check("S58-public-export-integrity-privacy-and-publication", all(name in {node.name for node in export_tree.body if isinstance(node, ast.FunctionDef)}
              for name in ("public_name", "reject_private", "validate_events", "validate_checkpoint", "manifest_header", "hosts_header", "read_public", "publish_no_replace"))
              and "auditmac" in strings(function(export_tree, "reject_private"))
              and "checkpointmac" in strings(function(export_tree, "reject_private"))
              and "private field in selected public artifact" in strings(function(export_tree, "reject_private"))
              and "public artifact changed while reading" in strings(function(export_tree, "read_public"))
              and call_lines(export_entry, "public_name") and call_lines(export_entry, "publish_no_replace")
              and "os.link" in ast.unparse(function(export_tree, "publish_no_replace"))
              and "os.rename" in ast.unparse(function(export_tree, "publish_no_replace")),
              "Bounded stable regular files only; private candidate/content rejection, retained publicMACs, manifest/host/receipt projections, exact inventory hashes and atomic no-overwrite publication")
        asset = repo / "internal/transferctl/consoleui/assets"
        ui_css = (asset / "session.css").read_text(encoding="utf-8")
        flow_css = (asset / "session-topology.css").read_text(encoding="utf-8")
        ui_html = (asset / "session.html").read_text(encoding="utf-8")
        ui_js = (asset / "session.js").read_text(encoding="utf-8")
        view_model = (asset / "session-view-model.js").read_text(encoding="utf-8")
        flow_js = (asset / "session-topology.js").read_text(encoding="utf-8")
        flow_model = (asset / "session-topology-model.js").read_text(encoding="utf-8")
        asset_tests = (repo / "internal/transferctl/consoleui/session_assets_round3_test.go").read_text(encoding="utf-8")
        browser_tests = (repo / "scripts/test-transfer-session-browser.cjs").read_text(encoding="utf-8")
        check("S59-neutral-observation-design-system",
              (repo / "docs/transferctl-session-design.md").is_file()
              and all(token in ui_css for token in ("--text-xs:12px", "--text-sm:13px", "--text-md:15px", "--text-lg:20px", "--text-xl:28px", "font-variant-numeric:tabular-nums"))
              and not any(token in ui_css + flow_css for token in ("linear-gradient(", "radial-gradient(", "backdrop-filter:", "text-shadow:"))
              and "TestSessionRoundFourNeutralTypeAndContrast" in asset_tests and "ratio < 4.5" in asset_tests,
              "Neutral light/dark design, five readable type sizes, explicit AA color tests, and no gradients/glass/glow backgrounds")
        check("S60-single-session-information-architecture",
              all(token in ui_html for token in ('id="integrity-toggle"', 'id="summary-strip"', 'id="lane-list"', 'class="receiver-table"', 'id="diagnostic-summary"'))
              and "height:56px" in ui_css and "--nav-width:176px" in ui_css
              and not any(token in ui_html for token in ('id="kpi-grid"', 'id="lane-grid"', 'class="eyebrow"')),
              "One integrity badge and status strip, compact fixed header/navigation and Receiver rows replace repeated KPI/lane card summaries")
        check("S61-formatted-virtual-events-and-shareable-filters",
              all(token in view_model for token in ("value.toFixed(2)", "toISOString()", "value.slice(0, 8)", "KiB", "MiB", "function virtualWindow", "rowHeight = 32", "function filterURL"))
              and all(token in ui_js for token in ("renderEventRows", "virtualWindow(", "popstate"))
              and "Sanitized event projection" in ui_html
              and (repo / "scripts/test-transfer-session-view-model.cjs").is_file(),
              "Compact exact formatting, 32px virtual rows, URL/history filters and explicitly labeled sanitized API-event projection")
        check("S62-observed-three-dimensional-flow-and-equivalent-fallback",
              all(token in flow_js for token in ("THREE.OrthographicCamera", "THREE.InstancedMesh", "THREE.CylinderGeometry", "THREE.MeshLambertMaterial", "createFlowProjector", "prefers-reduced-motion", "requestAnimationFrame", "foreignObject"))
              and not any(token in flow_js for token in ("PerspectiveCamera", "OrbitControls", "MeshStandardMaterial", "CanvasTexture"))
              and all(token in flow_model for token in ("createFlowProjector", "projectFlowLayout", "symbolPosition")),
              "Recorded Flow retains its orthographic data projection and indexed real-event instances, adds matte cylinder nodes and bounded manual rotation, and shares exact data with the animated local SVG fallback")
        check("S63-keyboard-loading-and-focus-behavior",
              all(token in ui_html for token in ('id="boot-loading"', 'id="boot-retry"', 'id="shortcuts-dialog"'))
              and all(token in ui_js for token in ("initialAuthCheck", "ArrowLeft", "ArrowRight", "Escape", "event.key === \"/\""))
              and "focus-visible" in ui_css and "keydown" in flow_js,
              "Static boot skeleton avoids authenticated login flash; retry, keyboard navigation/evidence access and visible focus are explicit")
        check("S64-cursor-consistency-and-recorded-unknown-values",
              "overviewProjection" in ui_js and "overviewSnapshot" in ui_js
              and "onProjection" in flow_js and "not recorded" in view_model
              and "recordedAt" in view_model and "failed: null" in flow_model,
              "Flow and Overview share the same historical projection; unavailable failed/S/O history is not fabricated as zero or a future checkpoint")
        axe = repo / "scripts/vendor/axe-core"
        axe_members = {"axe.min.js": "20c09fe157a8a34a30e241aaa1fcdade657734f08ab379ecfbeb7d45cc46e878",
                       "LICENSE": "af175b9d96ee93c21a036152e1b905b0b95304d4ae8c2c921c7609100ba8df7e"}
        check("S65-pinned-offline-accessibility-test-dependency",
              all((axe / name).is_file() and hashlib.sha256((axe / name).read_bytes()).hexdigest() == digest for name, digest in axe_members.items())
              and "MPL-2.0" in (repo / "THIRD_PARTY.md").read_text(encoding="utf-8")
              and "axe-core" in browser_tests and "axe.min.js" not in ui_html + ui_js + flow_js,
              "Unmodified axe-core4.14.0 bytes and MPL-2.0 notice are review/test dependencies only, never production assets or external network requests")
        handler_source = (repo / "internal/transferctl/consoleui/session_handler.go").read_text(encoding="utf-8")
        check("S66-data-api-projection-and-static-route-boundary",
              '"/session-view-model.js"' in handler_source
              and '"/session-view-model.js", "text/javascript"' in asset_tests
              and "Object.fromEntries" in view_model and "publicEvent" in ui_js
              and "previous_event_hash" not in view_model and "audit_mac" not in view_model
              and '"/scripts/vendor/axe-core/axe.min.js"' in asset_tests,
              "Only the pure presentation module gains a fixed static route; existing redacted event DTO fields remain the inspector boundary and test-only assets stay unavailable")
        loader = (repo / "internal/transferctl/session_loading.go").read_text(encoding="utf-8")
        loader_tests = (repo / "internal/transferctl/session_loading_test.go").read_text(encoding="utf-8")
        public_handler = (repo / "internal/transferctl/session.go").read_text(encoding="utf-8")
        cold_browser = (repo / "scripts/test-session-loading-browser.cjs").read_text(encoding="utf-8")
        check("S67-grouped-diagnostics-preserve-original-decisions",
              "function diagnosticGroups" in view_model
              and all(token in ui_html for token in ('id="diagnostic-findings"', 'id="diagnostic-more"'))
              and all(token in ui_js for token in ("diagnostic-group", "diagnostic-hit", "View evidence", "may be caused by an unreachable Receiver rather than the agents"))
              and "group.items.push" in view_model and "group.count++" in view_model,
              "Presentation groups every unchanged rule hit once, initially collapses findings and offers per-hit evidence plus tentative Receiver context")
        check("S68-readable-actual-flow-geometry",
              all(token in flow_model for token in ("flowEdgeWidth", "Math.sqrt", "displayFlowWidth", "gaugeFraction"))
              and all(token in flow_js for token in ("renderedGauges", "renderedEdges", "sourceConnections", "source_edge_semantics", "structural context, not result evidence", "track_angle", "arc_fraction"))
              and not re.search(r"^\+", flow_css, re.M)
              and "--flow-ring-track" in flow_css and "flow-source-link" in flow_css,
              "Observed completed volume controls square-root widths; actual trust arcs retain neutral tracks; faint full source links are separate structural context, never recorded result counts")
        check("S69-compact-exact-charts-and-whole-second-tracks",
              all(token in ui_js for token in ("trust-hover-point", "event-track-row", "data-tick-ms", "secondTicks"))
              and "trust-points" not in ui_js
              and "id=\"agent-chart-description\"" in ui_html
              and "height:112px" in ui_css and "justify-content:flex-start" in ui_css,
              "Continuous exact S/O curves use hover-only samples and separate transitions, while four Timeline tracks use integer-second ticks and uniform status spacing")
        check("S70-background-completed-cache-and-private-progress",
              all(token in loader for token in ("NewSessionLoader", "cloneSessionSnapshot", "context.WithCancel", "<-l.done", "l.ready = false"))
              and 'case "/api/loading"' in public_handler
              and all(token in loader_tests for token in ("TestSessionLoaderInitialProgressAuthenticationAndSuccessSchema", '"/api/loading"', "http.MethodPost")),
              "One joined background worker publishes completed immutable snapshots only; authenticated GET progress never grants control or replaces final integrity verdicts")
        check("S71-honest-cold-and-percentile-measurements",
              all(token in browser_tests for token in ("p95_ms <= 20", "p99_ms <= 34", "background_loader_isolation", "lower_frames_discarded: false"))
              and all(token in cold_browser for token in ("skeleton_ms < 500", "interactive_target_hard_gate: false", "model_to_interactive_ms", "premature_verified"))
              and 'const { SessionTopology } = await import("/session-topology.js")' in ui_js
              and ui_js.index("const shellPaintFrame = await") < ui_js.index('await import("/session-topology.js")'),
              "Fresh single-source cold startup reports skeleton, progress and interaction separately; isolated16x replay/view-switch measurements retain every frame and enforce p95/p99")
        public_go = (repo / "internal/transferctl/public_replay.go").read_text(encoding="utf-8")
        public_cli = (repo / "cmd/transferctl/publish_replay.go").read_text(encoding="utf-8")
        public_tests = (repo / "internal/transferctl/public_replay_test.go").read_text(encoding="utf-8")
        publish_source = (demo / "replay_publish.py").read_text(encoding="utf-8")
        site_source = (demo / "replay_site.py").read_text(encoding="utf-8")
        publish_tree, site_tree = ast.parse(publish_source), ast.parse(site_source)
        publish_entry = function(publish_tree, "publish_replay")
        build_entry, build_static, scan_static = (function(site_tree, name)
                                                for name in ("build_site", "_build_site_locked", "scan_site"))
        public_js = (asset / "session-public-replay.js").read_text(encoding="utf-8")
        check("S72-offline-original-chain-and-MAC-required",
              all(token in public_go for token in ("func ExportPublicReplay", "NewSessionModel(options)", "model.Snapshot(ctx)",
                  'snapshot.Integrity.ChainStatus != "verified"', 'snapshot.Integrity.MACStatus != "verified"',
                  "snapshot.Integrity.Truncated", "count != snapshot.Integrity.Lines"))
              and all(token in public_cli for token in ('"secret-file"', "readSessionSecret(secretPath)", "defer clear(key)", "transferctl.WritePublicReplay"))
              and '"net/http"' not in public_go + public_cli,
              "Offline export requires the existing complete verified original chain and every MAC, rejects truncation/count mismatch and receives authentication only through a local file")
        attestation_struct = public_go.split("type PublicReplayAttestation struct {", 1)[1].split("}", 1)[0]
        check("S73-public-derived-chain-and-ephemeral-export-statement",
              set(re.findall(r'json:"([a-z_]+)"', attestation_struct)) == {"schema", "algorithm", "statement", "public_key", "signature"}
              and all(token in public_go for token in ("publicReplayProjection(snapshot)", "PublicReplayEventDomain + previous", "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
                  "clear(privateKey.D.Bits())", "privateKey.D.SetInt64(0)", "sha256.Sum256(statement)", "ecdsa.Sign(rand.Reader, privateKey, digest[:])",
                  "r.FillBytes(signature[:32])", "s.FillBytes(signature[32:])", "elliptic.Marshal(elliptic.P256()", "ECDSA_P256_SHA256", "hex.EncodeToString(signature)",
                  "self_signed_export_statement_not_independent_identity", "os.O_EXCL"))
              and all(token in public_tests for token in ("TestPublicReplayRealFixturesAuthenticateAndRetainCounts", "TestPublicReplayRejectsOriginalAuthenticationAndIncompleteEvidence",
                  "TestPublicReplayProjectionUsesIdentityAliasesAndExactPublicCodes", "TestPublicReplayExistingOutputNeverReplaced")),
              "Typed public projection gets a separate domain-separated chain and explicit native ECDSA P-256/SHA-256 statement with fixed raw r32+s32 encoding; its ephemeral self-supplied signer is not an independent identity, and private signing bytes never enter the public struct")
        check("S74-browser-verifies-exact-derived-package-before-display",
              all(token in public_js for token in ("crypto.subtle.verify", 'name: "ECDSA"', 'namedCurve: "P-256"', 'hash: "SHA-256"',
                  'attestation.algorithm === "ECDSA_P256_SHA256"', 'claims.algorithm === "ECDSA_P256_SHA256"',
                  "claims.snapshot_sha256 === await hash(snapshotBytes)",
                  "event.previous_hash === previous", "event.sequence === index + 1", "JSON.stringify(JSON.parse(event.payload))", "claims.derived_last_hash",
                  'credentials: "omit"', 'method: "GET"', "self-signed export statement; not an independently trusted identity"))
              and not re.search(r'''/api/|method\s*:\s*["'](?:POST|PUT|DELETE)["']''', public_js),
              "Public browser code reads only static GET packages, requires the explicit native ECDSA P-256/SHA-256 algorithm, verifies statement/snapshot/exact derived sequence and labels original MAC verification as export-time only without a cryptographic or CSP fallback")
        check("S75-public-demo-entry-never-creates-deployment-transport",
              "publish-replay" in strings(function(tree, "main"))
              and "replay_publish.publish_replay" in ast.unparse(function(tree, "main"))
              and all(value in strings(publish_entry) for value in ("publish-replay", "-secret-file", "-replay", "-out"))
              and "-secret" not in strings(publish_entry)
              and call_lines(publish_entry, "validated_binary") and call_lines(publish_entry, "replay_site.build_site")
              and not any(isinstance(node, (ast.Import, ast.ImportFrom)) and any(alias.name.split('.')[0] in {"socket", "urllib", "http", "demo"} for alias in node.names)
                          for node in ast.walk(publish_tree))
              and "set(manifest) == allowed" in ast.unparse(function(publish_tree, "validated_binary")),
              "The public-export branch uses the exact new dist digest manifest and a local offline subprocess, stages only three public files and never constructs SSH/network transport or passes an authentication value in argv")
        site_tests = (demo / "test_replay_site.py").read_text(encoding="utf-8")
        vendor_exception_declaration = next(node for node in site_tree.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "VENDOR_URL_EXCEPTIONS" for target in node.targets))
        vendor_extra_references = next(ast.literal_eval(node.generators[0].iter) for node in ast.walk(vendor_exception_declaration)
                                       if isinstance(node, ast.GeneratorExp))
        public_scalar_source = ast.unparse(function(site_tree, "_public_scalar"))
        public_schema_source = ast.unparse(function(site_tree, "validate_public_json"))
        check("S76-whole-site-scan-and-exact-member-allowlist",
              all(name in {node.name for node in site_tree.body if isinstance(node, ast.FunctionDef)}
                  for name in ("content_findings", "public_data", "scan_site", "validate_index", "plain", "read", "_public_scalar", "validate_public_json", "allowed_count_code"))
              and all(token in site_source for token in ("IP_CANDIDATE", "ipaddress.ip_address", "base64_like", "[A-Za-z0-9+/_-]{80,}", "AS64500", "capdemo", "PRIVATE", "secret|token", "VENDOR_URL_EXCEPTIONS"))
              and all(token in ast.unparse(scan_static) for token in ("root.rglob('*')", "name not in allowed", "content_findings(value, name, exceptions)", "allowed - actual", "'all_files_scanned': True"))
              and "line_sha256" in strings(function(site_tree, "content_findings"))
              and "file_sha256" in strings(function(site_tree, "content_findings"))
              and len(vendor_extra_references) == len(set(vendor_extra_references)) == 4
              and all(len(row) == 2 and all(re.fullmatch(r"[0-9a-f]{64}", value) for value in row) for row in vendor_extra_references)
              and "9edde002b066a9a05676a6127f67735b62baf399bdea529f2f7e31657da769e6" in site_source
              and "item['match_sha256']" in ast.unparse(function(site_tree, "content_findings"))
              and "item['line_sha256']" in ast.unparse(function(site_tree, "content_findings"))
              and all(value in strings(function(site_tree, "_public_scalar"))
                      for value in ("r1", "r2", "r3", "a1", "a2", "a3", "a4", "recorded-session", "os_detail", ""))
              and "allowed_count_code(value)" in public_scalar_source
              and all(token in public_schema_source for token in ("ROLE_FIELDS[role]", "DIAGNOSTIC_TEXT", "RULE_TEXT", "allowed_count_code(key)", "content_findings(encoded(wrapper), name)", "_public_scalar(value, role, field)"))
              and call_lines(function(site_tree, "public_data"), "validate_public_json")
              and all(token in site_tests for token in ("test_URL_safe_base64_is_rejected_plain_and_after_JSON_decoding", "test_URL_safe_base64_scan_preserves_previous_artifact", "test_contextual_identity_fields_cannot_publish_private_values", "test_vendor_reference_exception_is_exact_not_a_file_bypass")),
              "Every deployed file is scanned for IPs/private literals/standard and URL-safe long encodings, including decoded JSON strings; contextual schemas constrain identities, OS detail and prose. Five exact upstream reference URLs bind filename, pinned full file, line and match, never a file bypass")
        check("S77-shared-renderer-static-build-removes-private-adapters",
              all(ui_js.count("/* static-live-" + region + ":start */") == ui_js.count("/* static-live-" + region + ":end */") == 1
                  for region in ("state", "transport", "mode", "integrity", "actions", "poll"))
              and all(name in {node.name for node in site_tree.body if isinstance(node, ast.FunctionDef)} for name in ("replace_region", "compile_renderer", "compile_html"))
              and "source.count(begin) == source.count(end) == 1" in ast.unparse(function(site_tree, "replace_region"))
              and "private adapter survived static compilation" in strings(function(site_tree, "compile_renderer"))
              and "private document adapter survived static compilation" in strings(function(site_tree, "compile_html"))
              and len(call_lines(build_entry, "_build_site_locked")) == 1
              and call_lines(build_static, "compile_renderer") and call_lines(build_static, "compile_html"),
              "The locking build entry calls the publication body once; that body shares the exact numerical/rendering body through both compilers. Bounded uniquely marked adapters remove login, live polling, API and write paths, with fail-closed compiler checks; embedded live authentication is not weakened")
        headers = next((ast.literal_eval(node.value) for node in site_tree.body if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "HEADERS" for target in node.targets)), "")
        check("S78-strict-static-headers-and-scan-before-promotion",
              isinstance(headers, str) and all(value in headers for value in ("default-src 'self'", "script-src 'self'", "style-src 'self'", "connect-src 'self'",
                  "object-src 'none'", "form-action 'none'", "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer", "Permissions-Policy:", "/data/*", "Cache-Control: no-store"))
              and "unsafe-" not in headers and "scan_site(stage)" in ast.unparse(build_static)
              and static_scan_rejects_before_promotion(build_static)
              and ast.unparse(build_static).index("scan_site(stage)") < ast.unparse(build_static).index("os.rename(stage, out)"),
              "Local static output sets self-only strict execution headers and data no-store; a complete successful release scan is required before guarded directory promotion, preserving prior output on failure")
        check("S79-recorded-unsuccessful-paths-and-no-idle-chart-cursor",
              all(token in flow_model for token in ("assignments.get(assignmentKey)", 'event.type === "timeout"', "counts.completed === 0 && counts.rejected === 0", "edgeIndex.get(key)[kind].push(item)"))
              and all(token in flow_js for token in ("flow-attempt-edge", '"stroke-dasharray": "6 4"', "edge.attempt_only", "edgeDescription"))
              and 'chart.addEventListener("focusout"' in ui_js and 'chart.addEventListener("pointerleave"' in ui_js
              and "syncCrosshair(null)" in ui_js and 'visibility: "hidden"' in ui_js,
              "Unsuccessful-only pairs show gray dashed paths from actual result/lease events, anonymous expiry uses only prior exact assignment, stale remains separate and non-hover chart cursors clear on leave/navigation/focus exit")
        static_docs = (repo / "docs/transferctl-static-replay.md").read_text(encoding="utf-8")
        check("S80-explicit-publication-and-optional-live-documentation",
              all(value in static_docs for value in ("replay.shenming.my", "publish-replay", "pages deploy site", "transfer-replay", "live.shenming.my"))
              and ("Cloudflare Access" in static_docs
                   or all(value in static_docs for value in ("Cloudflare Tunnel", "Access", "OTP", "精确邮箱 Allow")))
              and "wrangler" not in strings(build_entry) + strings(build_static) and "cloudflared" not in strings(publish_entry),
              "Cloudflare deployment/domain binding, scenario updates/removal and optional protected live tunnel remain operator documentation, never executed by local build/export")
        code, _ = git(repo, "merge-base", "--is-ancestor", SESSION_ROUND5B_BASE, SESSION_ROUND5C_BASE, permitted=(0, 1))
        _, bcount = git(repo, "rev-list", "--count", SESSION_ROUND5B_BASE + ".." + SESSION_ROUND5C_BASE)
        _, bchanges = git(repo, "diff", "--name-only", SESSION_ROUND5B_BASE, SESSION_ROUND5C_BASE, "--")
        check("S81-reviewed-round5b-baseline-and-no-Go-change",
              code == 0 and 1 <= int(bcount.strip()) <= 3
              and all(not name.endswith(".go") and name in SESSION_ROUND5_PATHS for name in bchanges.splitlines()),
              "One to three appended local commits descend from reviewed3eaf5e89; this finishing round does not alter any Go source")
        catalog_html = (asset / "session-catalog.html").read_text(encoding="utf-8")
        catalog_css = (asset / "session-catalog.css").read_text(encoding="utf-8")
        catalog_js = (asset / "session-catalog.js").read_text(encoding="utf-8")
        check("S82-descriptive-catalog-and-bounded-heading",
              "Secure Chunk-Level Verification — Recorded Runs" in catalog_html
              and all(value in catalog_html for value in ("Ch'ng Shen Ming", "Sunway University", "shenming.my", 'id="report-link"', 'id="source-link"'))
              and "RECORDED SESSIONS" not in catalog_html and "recorded for review." not in catalog_html
              and re.search(r"\.catalog-intro h1\s*\{\s*font-size:\s*28px;", catalog_css) is not None,
              "The catalog uses the requested descriptive project heading at28px and public author/context rather than an uppercase eyebrow or slogan")
        check("S83-batch-export-remains-one-scanned-promotion",
              call_lines(publish_entry, "publish_requests") and call_lines(publish_entry, "validated_binary")
              and len(call_lines(publish_entry, "replay_site.build_site")) == 1
              and "load_batch" in {node.name for node in publish_tree.body if isinstance(node, ast.FunctionDef)}
              and "--batch-file" in strings(function(tree, "parser"))
              and "row['order']" in ast.unparse(publish_entry)
              and all(value in catalog_js for value in ('entry.kind === "debugging-case"', "Debugging case", "a.order ?? 4")),
              "Each batch authenticates and stages all exact scenario requests before one whole-site scan/promotion, with explicit narrative ordering and a debugging-case label")
        check("S84-configured-links-stay-public-and-optional",
              "config.json" in site_source and "validate_config" in {node.name for node in site_tree.body if isinstance(node, ast.FunctionDef)}
              and all(value in public_js for value in ("validateSiteConfig", 'url.protocol === "https:"', "!url.search", "!url.hash", "!url.port", "!url.username", "!url.password"))
              and 'if (value) { link.href = value; link.hidden = false; }' in catalog_js
              and "[hidden] { display: none; }" in catalog_css,
              "Only exact public HTTPS project-link configuration is accepted; emptyReport/Source links remain hidden, with no external resource request")
        check("S85-compact-flow-and-complete-Receiver-information",
              all(value in flow_js for value in ("compactFlowLayout", 'stage.dataset.layout', "this.layout.compact"))
              and all(value in ui_js for value in ("recordingTitle", '`receiver-${key}`', 'cell.dataset.label = label', '["completed", "Completed"], ["rejected", "Rejected"], ["failed", "Failed"]'))
              and all(value in ui_css for value in ("data-label", "receiver-table")),
              "The narrow flow changes geometry only and hides passive edge labels; Receiver counts retain their exact values and the public title replaces an anonymous session ID")
        publish_docs = (repo / "docs/transferctl-static-publish.md").read_text(encoding="utf-8")
        root_files = next(ast.literal_eval(node.value) for node in site_tree.body if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name) and target.id == "ROOT_FILES" for target in node.targets))
        check("S86-operator-guide-retained-in-docs-and-static404-required",
              "404.html" in root_files and "PUBLISH.md" not in root_files
              and 'entries[\'404.html\'] = read(assets / \'session-not-found.html\')' in ast.unparse(build_static)
              and "PUBLISH.md" not in strings(build_static)
              and all(value in publish_docs for value in ("--batch-file", "config.json", "findings", "replay-site.zip", "wrangler pages deploy", "replay.shenming.my"))
              and all(value in ast.unparse(scan_static) for value in ("content_findings(value, name, exceptions)", "name not in allowed")),
              "Operator instructions stay in docs; the exact scanned static output requires404.html and excludesPUBLISH.md without bypassing any file-content scan")
        code, _ = git(repo, "merge-base", "--is-ancestor", SESSION_ROUND5C_BASE, SESSION_LOCAL_PREP_BASE, permitted=(0, 1))
        _, ccount = git(repo, "rev-list", "--count", SESSION_ROUND5C_BASE + ".." + SESSION_LOCAL_PREP_BASE)
        _, cchanges = git(repo, "diff", "--name-only", SESSION_ROUND5C_BASE, SESSION_LOCAL_PREP_BASE, "--")
        check("S87-round5c-two-fix-scope-and-frozen-scanner",
              code == 0 and 1 <= int(ccount.strip()) <= 3
              and set(cchanges.splitlines()) == SESSION_ROUND5C_PATHS
              and publication_scanner_identity(site_source) == "a38102fca896cc2f58945259ac7f5ad5eece22916f6d377449629f2c4cc99985",
              "The historical round5c commit changes only its exact projection/test/audit paths; every publication source line except ROOT_FILES and the authorized static-output builder remains identical to the reviewed round5c source")
        empty_tests = (repo / "internal/transferctl/session_empty_reason_test.go").read_text(encoding="utf-8")
        check("S88-empty-reason-and-private-executable-regressions",
              'SESSION_EMPTY_REASON_FIXTURE_OUT' in empty_tests
              and 'contents=True' in ast.unparse(publish_entry)
              and call_lines(publish_entry, "_stage_binary")
              and 'os.O_EXCL' in ast.unparse(function(publish_tree, "_stage_binary"))
              and any(isinstance(node, ast.Constant) and node.value == 0o700 for node in ast.walk(function(publish_tree, "_stage_binary")))
              and 'staging digest mismatch' in ast.unparse(function(publish_tree, "_stage_binary")),
              "A signed synthetic omitted/empty-reason fixture exercises shared projections; publication executes an exclusive private0700 copy of digest-checked bytes, never changesdist")
        code, _ = git(repo, "merge-base", "--is-ancestor", SESSION_LOCAL_PREP_BASE, SESSION_LOCAL_PREP_REVIEWED, permitted=(0, 1))
        _, prep_count = git(repo, "rev-list", "--count", SESSION_LOCAL_PREP_BASE + ".." + SESSION_LOCAL_PREP_REVIEWED)
        _, prep_chain = git(repo, "rev-list", "--reverse", "--parents", SESSION_LOCAL_PREP_BASE + ".." + SESSION_LOCAL_PREP_REVIEWED)
        _, prep_changes = git(repo, "diff", "--name-status", SESSION_LOCAL_PREP_BASE, SESSION_LOCAL_PREP_REVIEWED, "--")
        _, retry_changes = git(repo, "diff", "--name-status", SESSION_LOCAL_PREP_FIRST, SESSION_LOCAL_PREP_REVIEWED, "--")
        _, prep_go = git(repo, "diff", "--name-only", SESSION_LOCAL_PREP_BASE, ROUND6_REVIEWED, "--", "*.go")
        _, metadata_count = git(repo, "rev-list", "--count", SESSION_LOCAL_PREP_REVIEWED + ".." + SESSION_LOCAL_PREP_METADATA)
        _, metadata_chain = git(repo, "rev-list", "--parents", "-n", "1", SESSION_LOCAL_PREP_METADATA)
        _, metadata_changes = git(repo, "diff", "--name-status", SESSION_LOCAL_PREP_REVIEWED, SESSION_LOCAL_PREP_METADATA, "--")
        prep_rows = [line.split("\t") for line in prep_changes.splitlines()]
        retry_rows = [line.split("\t") for line in retry_changes.splitlines()]
        metadata_rows = [line.split("\t") for line in metadata_changes.splitlines()]
        metadata_parents = metadata_chain.split()
        check("S89-five-local-preparation-fixes-exact-scope",
              code == 0 and int(prep_count.strip()) == 2 and not prep_go.strip()
              and prep_chain.splitlines() == [
                  SESSION_LOCAL_PREP_FIRST + " " + SESSION_LOCAL_PREP_BASE,
                  SESSION_LOCAL_PREP_REVIEWED + " " + SESSION_LOCAL_PREP_FIRST]
              and retry_rows == [["M", "scripts/test-static-replay-browser.cjs"]]
              and {tuple(row) for row in prep_rows} == {
                  ("A" if name.endswith("session-not-found.html") else "M", name)
                  for name in SESSION_LOCAL_PREP_PATHS}
              and int(metadata_count.strip()) == 1
              and len(metadata_parents) == 2 and metadata_parents[1] == SESSION_LOCAL_PREP_REVIEWED
              and metadata_rows == [["A", SESSION_LOCAL_PREP_METADATA_PATH]],
              "The fixed e6998964..4457f6bd range contains exactly ae2d1085 then4457f6bd with their exact single-parent chain and eleven authorized paths; the second commit changes only the browser test. The fixed e12f95c4 metadata commit is one checker-only child adding the previously untracked check_static.py; subsequent changes must independently pass the round6 frontend-only scope assertion; every Go file remains unchanged")
        view_tests = (repo / "scripts/test-transfer-session-view-model.cjs").read_text(encoding="utf-8")
        flow_tests = (repo / "scripts/test-transfer-session-topology-model.cjs").read_text(encoding="utf-8")
        not_found = (asset / "session-not-found.html").read_text(encoding="utf-8")
        check("S90-cursor-count-title-speed-and404-regressions",
              'dataset.publicReplay === "true" ? document.body.dataset.recordingTitle : ""' in ui_js
              and 'label: failedSummary(state.snapshot, state.overviewProjection)' in ui_js
              and all(value in view_model for value in ("recordedFailedResults", "failedSummary", 'projection?.at_end === false', 'event.status === "failed"', "<= time"))
              and all(value in flow_model for value in ("defaultReplaySpeed", "extent.last - extent.first > 20000 ? 4 : 1"))
              and all(value in flow_js for value in ("this.speed = defaultReplaySpeed(snapshot)", "this.speedUserSelected = true"))
              and "recordedFailedResults" in view_tests and "failedSummary" in view_tests and "defaultReplaySpeed" in flow_tests
              and '<h1>Page not found</h1>' in not_found and 'href="/"' in not_found
              and '<script' not in not_found and 'style=' not in not_found,
              "Both shared renderers use the public scenario title and exact cursor-recorded failed outcomes, preserve unknown terminal chunk counts, default only durations over20s to4x with manual override, and publish a script-free404 in the catalog design")
        round6_browser = (repo / "scripts/test-transfer-session-round6-browser.cjs").read_text(encoding="utf-8")
        scope_code, _ = git(repo, "merge-base", "--is-ancestor", SESSION_ROUND6_BASE, ROUND6_REVIEWED, permitted=(0, 1))
        _, scope_paths = git(repo, "diff", "--name-only", SESSION_ROUND6_BASE, ROUND6_REVIEWED, "--")
        _, scope_go = git(repo, "diff", "--name-only", SESSION_ROUND6_BASE, ROUND6_REVIEWED, "--", "*.go", "go.mod", "go.sum")
        _, scope_count = git(repo, "rev-list", "--count", SESSION_ROUND6_BASE + ".." + ROUND6_REVIEWED)
        check("S91-round6-front-end-scope-and-frozen-backend",
              scope_code == 0 and 0 <= int(scope_count.strip()) <= 3
              and set(scope_paths.splitlines()) <= SESSION_ROUND6_PATHS and not scope_go.strip(),
              "Round6 descends from e12f95c4 with at most three local commits and only the exact frontend/test paths; every Go file, go.mod and go.sum remain unchanged")
        final_code, _ = git(repo, "merge-base", "--is-ancestor", ROUND6_REVIEWED, "HEAD", permitted=(0, 1))
        _, final_paths = git(repo, "diff", "--name-only", ROUND6_REVIEWED, "--")
        check("S93-1gib-finalization-exact-scope",
              final_code == 0 and set(final_paths.splitlines()) <= FINALIZATION_FIX_PATHS | MULTI_F2_PATHS,
              "After round6 only the exact finalization fix paths and the pinned demo-f2 multi-receiver paths may change; trust computation, internal/scheduler, internal/qos, go.mod and go.sum remain unchanged")
        f2_source = (repo / "cmd/coordinator/multi_f2.go").read_text(encoding="utf-8")
        main_go = (repo / "cmd/coordinator/main.go").read_text(encoding="utf-8")
        check("S101-multi-f2-opt-in-defaults-and-demo-flags",
              'flag.Duration("checkpoint-min-interval", 0,' in f2_source
              and 'flag.Bool("dispatch-saturation-break", false,' in f2_source
              and "checkpoint-min-interval" not in main_go and "dispatch-saturation-break" not in main_go
              and "'-checkpoint-min-interval', '1s'" in ast.unparse(coordinator)
              and "'-dispatch-saturation-break'" in ast.unparse(coordinator)
              and "coordinator_multi_options=checkpoint-min-interval,dispatch-saturation-break" in build,
              "Both multi-receiver optimisations default off in the Coordinator and are not read by the single-receiver loop; demo enables them explicitly and build-info records it")
        runtime_assets = [p for p in asset.iterdir() if p.is_file() and p.suffix in {".js", ".css"}
                          and (p.name.startswith("session") or p.name == "styles.css")]
        runtime_bytes = sum(p.stat().st_size for p in runtime_assets)
        added_bytes = sum(max(0, (repo / name).stat().st_size - size) for name, size in ROUND6_ASSET_BASE_BYTES.items())
        check("S92-pinned-three-and-bounded-local-resources",
              all((repo / name).is_file() and hashlib.sha256((repo / name).read_bytes()).hexdigest() == wanted
                  for name, wanted in ROUND6_VENDOR_PINS.items())
              and runtime_bytes <= 300 * 1024 and added_bytes <= 300 * 1024,
              f"Vendored three.js r186 and licenses retain their reviewed bytes; loaded session JS/CSS {runtime_bytes} bytes, positive added JS/CSS {added_bytes} bytes, each within300KiB")
        animation_projection = javascript_local_arrow(flow_model, "animationSymbols")
        check("S93-bounded-recorded-assignment-and-result-animation",
              all(value in flow_model for value in ('MAX_VISIBLE_SYMBOLS = 192', 'animation_kind: "assignment"',
                  'animation_kind: kind', 'const animationSymbols', 'Math.min(MAX_VISIBLE_SYMBOLS'))
              and all(value in flow_js for value in ("projector.animations", "symbolPosition", "activeSymbols.total", "activeSymbols.shown"))
              and animation_projection and 'return { total' in animation_projection,
              "Assignment/result animation indexes copy recorded observations only;192 display blocks are bounded and their represented event count is disclosed")
        play_member = javascript_member(flow_js, "togglePlay")
        check("S94-complete-svg-and-reduced-motion-playback",
              play_member and 'this.mode !== "3d"' not in play_member and 'this.reduced.matches' not in play_member
              and all(value in flow_js for value in ("moveSVGSymbols", "flow-block-symbol", "this.reduced.matches", "data_animation_active"))
              and 'animation:none!important' in ui_css.replace(' ', '') + flow_css.replace(' ', ''),
              "Replay and seek work in3D/SVG and reduced motion; reduced motion suppresses block animation, never the observation clock or counters")
        monitor = javascript_member(flow_js, "monitorFrame")
        check("S95-visible-automatic-fallback-and-released-webgl",
              all(value in flow_js for value in ("webglcontextlost", "WebGL render failed", "Sustained low frame rate", "disposeGPU"))
              and all(value in monitor for value in ("interval > 50", "fallbackSamples >= 24", "badFrameStreak >= 12", 'this.mode = "2d"'))
              and 'text($("topology-state"),this.fallback||' in flow_js,
              "Initialization/render/context loss and24+ measured frames with12 consecutive >50ms intervals fall back to animated2D with a visible toolbar notice and GPU disposal")
        check("S96-human-controlled-matte-three-dimensional-view",
              all(value in flow_js for value in ("THREE.CylinderGeometry", "THREE.MeshLambertMaterial", "this.pivot.rotation.set", "this.rotationX = .42", "this.rotationY = -.08"))
              and 'rotationY + (event.clientX - this.drag.x)' in flow_js
              and not any(value in flow_js for value in ("OrbitControls", "autoRotate", "rotation.y +=", "rotation.x +=")),
              "Matte geometric nodes have a stable slightly elevated initial view, bounded pointer-controlled orbit/zoom and reset, with no automatic rotation")
        check("S97-explicit-upload-and-terminal-chunk-units",
              all(value in view_model for value in ('failed upload${', 'failed chunk${', 'Failed chunks: not recorded'))
              and all(value in flow_js for value in ("failed upload", "rejected chunk", "completed chunk", "upload timeout"))
              and "terminal summary chunk units" in round6_browser and "failed upload edge unit" in round6_browser,
              "Historical failed upload outcomes are explicitly separate from authoritative terminal failed chunks; edge outcomes include their upload/chunk units")
        check("S98-layout-performance-and-real-data-browser-coverage",
              all(value in round6_browser for value in ('[600,800,1080]', 'width:390', 'label overlap', 'labels outside flow',
                  "'noWebGL','reduced'", 'slowFrames:true', 'old/new edge counters', 'p95_ms<=20', 'p99_ms<=34', 'elapsed<=2000'))
              and "revealAgentHistory" in ui_js and '"clip-path"' in ui_js,
              "Corresponding browser acceptance checks three heights/mobile, exact old/new counters, no-WebGL/reduced/slow-frame modes, cold<=2000ms and p95/p99 bounds; S/O curves reveal only recorded samples at the cursor")
        check("S99-unchanged-numeric-lane-agent-and-edge-projections",
              hashlib.sha256(javascript_local_arrow(flow_model, "at").encode()).hexdigest() == 'e9ca508fcbac22272a54691aec4e8b3664298efa4942e8acfa21a4f71abb5596'
              and hashlib.sha256(javascript_local_arrow(flow_model, "edges").encode()).hexdigest() == '626a08eea4b48e7299c8885c9353775798775c14c9d98b46d9ac2d1ec3595bd8',
              "The pre-round6 at() lane/agent projection and edges() exact counter projection retain their complete source bytes; animation is separate")
        check("S100-bounded-parallel-digests-retain-ordered-verification",
              all(value in public_js for value in ('offset += 64', 'await pending[local]',
                  'event.previous_hash === previous', 'event.event_hash === expected',
                  'JSON.stringify(snapshot.events[index])', 'if (outcome.error) throw outcome.error'))
              and public_js.index('crypto.subtle.verify') < public_js.index('offset += 64')
              and 'never reports a verified result' in (repo / "scripts/test-static-replay-model.cjs").read_text(encoding="utf-8"),
              "Public browser verification queues at most64 digest jobs but verifies every sequence/link/payload/hash in original order after the same signature/snapshot checks; tampering and first-break semantics stay fail-closed")
        report.update(exit_code=0, PASS=len(checks), FAIL=0, checks=checks,
                      findings=findings, skipped=skipped, scanned_source_files=scanned,
                      source_sha256={name: hashlib.sha256((demo / name).read_bytes()).hexdigest()
                                     for name in sorted(ALLOWED) if (demo / name).is_file()})
    except Exception as error:
        report.update(exit_code=20, PASS=sum(x["status"] == "PASS" for x in checks),
                      FAIL=sum(x["status"] == "FAIL" for x in checks) or 1, checks=checks,
                      findings=findings, skipped=skipped, exception_type=type(error).__name__,
                      error="Static review stopped; no secret/source contents are echoed")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
