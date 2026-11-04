"""Disposable PKI/config fixture; never reads or rewrites the operator bundle."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "deployment" / "corporate-services" / "prepare_bundle.py"
SPEC = importlib.util.spec_from_file_location("corporate_bundle_fixture", SOURCE)
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "Operator-only PKI preparation dependency not present")
class CorporateBundleTests(unittest.TestCase):
    def test_rendered_proxy_uses_apache_supported_key_and_backend_identity_with_verification(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "disposable-fixture-bundle"
            old_umask = os.umask(0o077)
            try:
                # This test checks serialized credentials/config, not Linux
                # path ownership. The production renderer keeps that guard.
                with patch.object(bundle, "private_destination", return_value=output):
                    bundle.render(str(output))
            finally:
                os.umask(old_umask)
            raw = (output / "dmz/etc/lab02-proxy/proxy-client.pem").read_bytes()
            self.assertIn(b"-----BEGIN RSA PRIVATE KEY-----\n", raw)
            self.assertNotIn(b"-----BEGIN PRIVATE KEY-----", raw)
            cert = x509.load_pem_x509_certificate(raw)
            key = serialization.load_pem_private_key(raw, password=None)
            self.assertEqual(cert.public_key().public_numbers(), key.public_key().public_numbers())
            for name in ("internal/etc/lab02-api/server.key", "dmz/etc/lab02-proxy/server.key", "operator-only/ca.key"):
                self.assertTrue((output / name).read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----\n"))
            config = (output / "dmz/etc/apache2/sites-available/lab02-api.conf").read_text()
            self.assertIn("ProxyPreserveHost Off\n", config)
            self.assertNotIn("ProxyPreserveHost On", config)
            self.assertIn("ProxyPass / https://api-backend.lab.test:8443/", config)
            for directive in ("SSLProxyVerify require", "SSLProxyCheckPeerName On", "SecRuleEngine On"):
                self.assertIn(directive + "\n", config)
            role_manifest = json.loads((output / "dmz/manifest.json").read_text())
            self.assertEqual(role_manifest["files"]["etc/lab02-proxy/proxy-client.pem"], hashlib.sha256(raw).hexdigest())
            self.assertFalse(any("operator-only" in name or name.endswith("ca.key") for name in role_manifest["files"]))


if __name__ == "__main__":
    unittest.main()
