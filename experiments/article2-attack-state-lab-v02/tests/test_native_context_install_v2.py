"""Closed-role native-v2 installer boundaries; no guest or installation calls."""
import base64
import copy
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "deployment/native-state-sensor-v2"
sys.path.insert(0, str(SOURCE))
spec = importlib.util.spec_from_file_location("native_v2_config_install_fixture", SOURCE / "install_context.py")
installer = importlib.util.module_from_spec(spec); spec.loader.exec_module(installer)


class NativeContextInstallV2Tests(unittest.TestCase):
    def payload(self, asset="DMZ"):
        value = {"schema_version": 2, "asset_id": asset,
            "source_stage": "/root/native-v2-source-stage-20261104T192528Z",
            "issuer_id": "lab02-change-authority", **{key: "a"*64 for key in
            ("source_manifest_sha256", "public_key_sha256", "qa_certificate_sha256", "service_certificate_sha256")},
            **{key: base64.b64encode(raw).decode() for key,raw in {
                "qa_certificate_base64": b"public QA fixture", "service_certificate_base64": b"public service fixture",
                "signed_registry_base64": b"signed registry fixture", "issuer_public_key_base64": b"public issuer fixture"}.items()},
            "service_private_key_base64": base64.b64encode(b"own service fixture").decode() if asset == "DMZ" else None}
        value["registry_file_sha256"] = installer.sha(b"signed registry fixture")
        return value

    def manifest(self):
        return {"schema_version": 2, "asset_id": "DMZ", "kind": "public_native_v2_source_stage_only",
            "runtime_source_directory": str(installer.RUNTIME), "module_sha256": {name: "b"*64 for name in installer.MODULES},
            "unit_sha256": "c"*64, "reviewed_v1_source_sha256": {
                "contract.py": "b6ffbc4cfd5e7ee4e0e2cbca599c8cc5fb39731f149d059413c0b7603b381653",
                "service.py": "d8c1b1377c9bf086ecafc51559cc48019599b8db721df4d7b152cd2e091c3cef"},
            **{key: False for key in ("etc_written", "unit_installed", "daemon_reloaded", "service_action", "credential_or_registry_staged")}}

    def test_selected_role_payload_preserves_material_and_internal_has_no_private_key(self):
        dmz = installer.decode_payload(self.payload())
        internal = installer.decode_payload(self.payload("INTERNAL"))
        self.assertEqual(dmz["service_private_key_base64"], b"own service fixture")
        self.assertNotIn("service_private_key_base64", internal)
        self.assertEqual(internal["signed_registry_base64"], b"signed registry fixture")

    def test_internal_rejects_other_role_key_and_unknown_private_material_fields(self):
        value = self.payload("INTERNAL"); value["service_private_key_base64"] = self.payload()["service_private_key_base64"]
        with self.assertRaisesRegex(ValueError, "never receive"):installer.decode_payload(value)
        for field in ("ca_private_key_base64", "issuer_private_key_base64", "qa_private_key_base64", "start_service"):
            value = self.payload(); value[field] = "unreserved"
            with self.assertRaisesRegex(ValueError, "closed"):installer.decode_payload(value)

    def test_pin_encoding_bound_and_review_path_cannot_be_relaxed(self):
        for field, changed in (("registry_file_sha256", "f"*64), ("source_manifest_sha256", "unknown"),
                ("source_stage", "/root/native-v2-source-stage-20261104T192528Z/../other"),
                ("qa_certificate_base64", "!invalid!"), ("issuer_public_key_base64", "a"*6000), ("schema_version", True)):
            value = self.payload(); value[field] = changed
            with self.subTest(field=field), self.assertRaises(ValueError):installer.decode_payload(value)

    def test_source_manifest_does_not_expand_runtime_file_or_role_scope(self):
        self.assertEqual(installer.validate_source_manifest(self.manifest(), "DMZ")["asset_id"], "DMZ")
        for changed in ("../external.py", "extra.py", "service.key"):
            value = self.manifest(); value["module_sha256"][changed] = "e"*64
            with self.assertRaisesRegex(ValueError, "closed staged"):installer.validate_source_manifest(value, "DMZ")
        value = self.manifest(); value["credential_or_registry_staged"] = True
        with self.assertRaises(ValueError):installer.validate_source_manifest(value, "DMZ")
        with self.assertRaises(ValueError):installer.validate_source_manifest(self.manifest(), "INTERNAL")

    def test_private_key_material_cannot_masquerade_as_public_leaf(self):
        for value in (b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----", b"not a certificate"):
            with self.assertRaisesRegex(ValueError, "one public"):installer.cert_pin(value)


if __name__ == "__main__":unittest.main()
