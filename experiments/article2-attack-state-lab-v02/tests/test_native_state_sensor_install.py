"""Fixed installer negative tests. No accounts, files, audit or services applied."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "deployment/native-state-sensor"
sys.path.insert(0, str(SOURCE))
import install_guest


def manifest(asset="DMZ"):
    return {"schema_version": 1, "asset_id": asset, "uid": 62020, "gid": 62020,
            "files": {path: "a" * 64 for path in install_guest.specifications(asset)}}


class NativeInstallTests(unittest.TestCase):
    def test_certificate_plan_import_creates_no_extra_stage_bytecode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            module = root / "opt/lab02/native-state-sensor/contract.py"
            module.parent.mkdir(parents=True)
            module.write_text("def validate_config(value):\n    return value\n")
            fixture = b"fixed research fixture"
            config = {"asset_id": "DMZ", "uid": 62020, "python_executable": install_guest.os.path.realpath("/usr/bin/python3"),
                      "fixture_sha256": hashlib.sha256(fixture).hexdigest()}
            payload = {"etc/lab02-native/ca.crt": b"public CA fixture", "etc/lab02-native/config.json": json.dumps(config).encode(),
                       "srv/lab02-native/fixture.bin": fixture}
            with patch.object(install_guest, "CA_SHA", hashlib.sha256(payload["etc/lab02-native/ca.crt"]).hexdigest()), \
                 patch.object(install_guest, "checked", return_value=b"public-key-fixture"):
                install_guest.validate_certificates(root, payload, "DMZ")
            self.assertEqual(list(root.rglob("*.pyc")), [])
            self.assertFalse((module.parent / "__pycache__").exists())

    def test_manifest_rejects_other_roles_ca_private_operator_keys_and_path_escape(self):
        for path in ("etc/lab02-native/ca.key", "root/.ssh/lab02-eve-management",
                     "../etc/shadow", "/etc/shadow", "internal/etc/lab02-native/server.key"):
            value = manifest(); value["files"][path] = "b" * 64
            with self.subTest(path=path), self.assertRaises(ValueError):
                install_guest.review_manifest(value, "DMZ")
        value = manifest("INTERNAL"); value["files"]["etc/lab02-native/remote-client.key"] = "a" * 64
        with self.assertRaises(ValueError): install_guest.review_manifest(value, "INTERNAL")

    def test_uid_gid_and_role_are_exact_reviewed_identity(self):
        install_guest.review_manifest(manifest(), "DMZ")
        for field, value in (("uid", 0), ("gid", 65534), ("asset_id", "INTERNAL")):
            modified = manifest(); modified[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                install_guest.review_manifest(modified, "DMZ")
        with self.assertRaises(ValueError): install_guest.specifications("SOC")

    def test_default_plan_never_creates_accounts_or_writes_or_calls_systemctl(self):
        with patch.object(install_guest, "stage_payload", return_value=(manifest(), {})), \
             patch.object(install_guest, "validate_certificates"), \
             patch.object(install_guest, "fresh_preflight", return_value={}), \
             patch.object(install_guest, "write_new") as write, \
             patch.object(install_guest, "checked") as command:
            result = install_guest.install(Path("/reviewed/stage"), "DMZ", "a" * 64, "boot", "machine")
            self.assertEqual(result["status"], "reviewed_plan_only")
            self.assertFalse(result["listener_started"])
            self.assertFalse(result["audit_changed"])
            write.assert_not_called(); command.assert_not_called()

    def test_audit_and_files_cannot_apply_in_one_hidden_stage(self):
        with patch.object(install_guest, "stage_payload") as payload:
            with self.assertRaisesRegex(ValueError, "separate reviewed stages"):
                install_guest.install(Path("/stage"), "DMZ", "a" * 64, "boot", "machine", apply=True, apply_audit=True)
            payload.assert_not_called()

    def test_owned_audit_conflict_refuses_before_writes_or_auditctl(self):
        with patch.object(install_guest, "stage_payload", return_value=(manifest(), {})), \
             patch.object(install_guest, "validate_certificates"), \
             patch.object(install_guest, "fresh_preflight", return_value={}), \
             patch.object(install_guest, "audit_state", return_value=({}, ["-a always,exit -F uid=62020 -k someone_else"])), \
             patch.object(install_guest, "write_new") as write, \
             patch.object(install_guest, "checked") as command:
            with self.assertRaisesRegex(ValueError, "already exists"):
                install_guest.install(Path("/stage"), "DMZ", "a" * 64, "boot", "machine", apply_audit=True)
            write.assert_not_called(); command.assert_not_called()
        self.assertNotIn("-D", install_guest.ADD_RULE)


if __name__ == "__main__":
    unittest.main()
