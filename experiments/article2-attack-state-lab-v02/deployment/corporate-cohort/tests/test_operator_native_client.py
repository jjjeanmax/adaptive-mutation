"""Temporary generated certificate fixtures only; no real leaf or traffic use."""
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
specification = importlib.util.spec_from_file_location("cohort_native_operator_fixture", HERE / "operator_native_client.py")
operator = importlib.util.module_from_spec(specification);specification.loader.exec_module(operator)


class NativeCohortOperatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def b64(raw):return base64.b64encode(raw).decode()
        cls.scratch = tempfile.TemporaryDirectory();root = Path(cls.scratch.name)
        def openssl(*arguments):subprocess.run([operator._openssl(), *arguments], check=True, capture_output=True, timeout=10)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(root / "fixture-ca.key"), "-out", str(root / "fixture-ca.crt"),
                "-subj", "/CN=artificial-source-fixture", "-days", "1")
        ca_raw = (root / "fixture-ca.crt").read_bytes()
        cls.ca_pin = hashlib.sha256(ca_raw).hexdigest()
        cls.payload = {"public": {name: b64(raw) for name, raw in operator.public_sources().items()}, "credentials": {}}
        cls.certificates = {}
        for principal in sorted(operator.QA):
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(root / (principal + ".key")), "-out", str(root / (principal + ".csr")),
                    "-subj", "/CN=" + principal)
            openssl("x509", "-req", "-in", str(root / (principal + ".csr")), "-CA", str(root / "fixture-ca.crt"), "-CAkey", str(root / "fixture-ca.key"),
                    "-CAcreateserial", "-out", str(root / (principal + ".crt")), "-days", "1")
            certificate = (root / (principal + ".crt")).read_bytes()
            cls.certificates[principal] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.decode())).hexdigest()
            cls.payload["credentials"][principal] = {"ca.crt": b64(ca_raw), "client.crt": b64(certificate), "client.key": b64((root / (principal + ".key")).read_bytes())}

    @classmethod
    def tearDownClass(cls):cls.scratch.cleanup()

    def receipt(self):
        return {"status": "cohort_native_client_staged_not_executed", "node": 6, "uid": 1000, "source_sha256": operator.PUBLIC_PINS,
                "native_client_certificate_sha256": self.certificates, "qa_leaf_count": 3,
                "ssl_keypairs_verified": True, "private_payload_in_receipt": False}

    def test_exact_three_qa_keypairs_and_current_public_service_are_validated_in_ram(self):
        with patch.object(operator, "CA_SHA", self.ca_pin):public, leaves = operator.validate_payload(self.payload, self.certificates)
        self.assertEqual(set(leaves), {"qa_tr", "qa_va", "qa_te"})
        self.assertEqual(hashlib.sha256(public["service.py"]).hexdigest(), operator.PUBLIC_PINS["service.py"])
        self.assertTrue(operator.PUBLIC_PINS["service.py"].startswith("d8c1"))

    def test_dmz_service_leaf_extra_private_key_and_changed_source_refused_before_console(self):
        variants = []
        payload = copy.deepcopy(self.payload);payload["credentials"]["dmz_svc_tr"] = payload["credentials"].pop("qa_tr");variants.append(payload)
        payload = copy.deepcopy(self.payload);payload["credentials"]["qa_tr"]["issuer.key"] = "invalid";variants.append(payload)
        payload = copy.deepcopy(self.payload);payload["public"]["service.py"] = base64.b64encode(b"unreviewed").decode();variants.append(payload)
        for payload in variants:
            with patch.object(operator, "CA_SHA", self.ca_pin), patch.object(operator.console_helper, "_with_console") as connect, self.assertRaises(operator.Refused):
                operator.stage(types.SimpleNamespace(node=6), payload, self.certificates)
            connect.assert_not_called()

    def test_wrong_ca_der_pin_and_swapped_private_key_are_refused(self):
        with self.assertRaises(operator.Refused):operator.validate_payload(self.payload, self.certificates)
        changed = copy.deepcopy(self.certificates);changed["qa_tr"] = "a" * 64
        with patch.object(operator, "CA_SHA", self.ca_pin), self.assertRaisesRegex(operator.Refused, "keypair_pin"):
            operator.validate_payload(self.payload, changed)
        payload = copy.deepcopy(self.payload);payload["credentials"]["qa_tr"]["client.key"] = payload["credentials"]["qa_va"]["client.key"]
        with patch.object(operator, "CA_SHA", self.ca_pin), self.assertRaisesRegex(operator.Refused, "keypair_pin"):
            operator.validate_payload(payload, self.certificates)

    def test_staging_uses_acknowledged_chunked_stdin_and_safe_public_receipt(self):
        seen = []
        class Console:
            def _prepare_private_stdin(inner):seen.append("echo-history-off")
            def _fixed_frame(inner, body, *, restore_echo):
                self.assertEqual(seen, ["echo-history-off"])
                self.assertTrue(body.startswith("/usr/bin/python3 - <<'LAB02_NATIVE_COHORT_PRIVATE_STDIN_"))
                self.assertTrue(restore_echo)
                self.assertTrue(all(len(line.encode()) < 3500 for line in body.splitlines()))
                self.assertNotIn("-----BEGIN PRIVATE KEY-----", body)
                return self.receipt()
        with patch.object(operator, "CA_SHA", self.ca_pin):receipt = operator._stage(Console(), self.payload, self.certificates)
        self.assertFalse(receipt["private_payload_in_receipt"])
        self.assertNotIn("client.key", json.dumps(receipt))
        self.assertNotIn("dmz_svc", json.dumps(receipt))

    def test_run_is_exactly_one_action_and_one_fixed_split_credentials_directory(self):
        recorded = []
        class Console:
            def _fixed_frame(inner, body):
                recorded.append(body)
                return [{"operation": operation, "response": {"result": "success"}, "native_evidence": False} for operation in ("open_session", "remote_inventory")]
        def no_network(args, operation, **kwargs):return operation(Console())
        with patch.object(operator.console_helper, "_with_console", side_effect=no_network):
            result = operator.run_case(types.SimpleNamespace(node=6), "va", "remote_inventory", self.receipt())
        self.assertEqual(len(recorded), 1)
        self.assertIn("/home/lab02/.config/lab02-corporate-native/qa_va", recorded[0])
        self.assertIn("10.10.20.10", recorded[0])
        self.assertLess(len(recorded[0].encode()), 3200)
        self.assertNotIn("dmz_svc", recorded[0]);self.assertNotIn("lab02-native-client'", recorded[0])
        self.assertFalse(result["native_evidence"])
        self.assertEqual(len(result["responses"]), 2)

    def test_unknown_split_multiple_actions_or_changed_stage_pin_cannot_connect(self):
        for split, action in (("qa_tr", "inventory"), ("tr", "inventory remote_inventory"), ("te", "shell")):
            with patch.object(operator.console_helper, "_with_console") as connect, self.assertRaises(operator.Refused):
                operator.run_case(types.SimpleNamespace(node=6), split, action, self.receipt())
            connect.assert_not_called()
        receipt = self.receipt();receipt["source_sha256"] = {**operator.PUBLIC_PINS, "service.py": "a" * 64}
        with patch.object(operator.console_helper, "_with_console") as connect, self.assertRaises(operator.Refused):
            operator.run_case(types.SimpleNamespace(node=6), "tr", "inventory", receipt)
        connect.assert_not_called()


if __name__ == "__main__":unittest.main()
