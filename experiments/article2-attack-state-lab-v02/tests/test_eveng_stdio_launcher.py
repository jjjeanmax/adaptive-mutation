"""Credential/TLS behavior can be checked without installing MCP dependencies."""
import importlib.util
import unittest
from pathlib import Path

path=Path(__file__).resolve().parents[1]/"deployment"/"eve-ng-mcp"/"run_eveng_stdio.py"
spec=importlib.util.spec_from_file_location("eveng_stdio_launcher",path)
launcher=importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)


class EvengLauncherTests(unittest.TestCase):
    def test_missing_credentials_do_not_fall_back_to_upstream_admin_defaults(self):
        for values in ({},{"EVENG_HOST":"eve.local","EVENG_USERNAME":"admin"},
                       {"EVENG_HOST":"eve.local","EVENG_USERNAME":"  ","EVENG_PASSWORD":"secret"}):
            with self.subTest(keys=sorted(values)),self.assertRaises(launcher.ConfigurationError) as error:
                launcher.prepare_environment({},values)
            self.assertNotIn("secret",str(error.exception))

    def test_local_configuration_preserves_password_and_secure_tls_defaults(self):
        values={"EVENG_HOST":"192.0.2.1","EVENG_USERNAME":"operator","EVENG_PASSWORD":" keep spaces "}
        result=launcher.prepare_environment({},values)
        self.assertEqual(result["EVENG_PASSWORD"]," keep spaces ")
        self.assertEqual(result["EVENG_SSL_VERIFY"],"true")
        self.assertEqual(result["SECURITY_DISABLE_SSL_WARNINGS"],"false")
        self.assertEqual(result["MCP_TRANSPORT"],"stdio")
        self.assertNotIn("EVENG_SSL_VERIFY",values)

    def test_explicit_local_tls_override_and_process_credentials_take_precedence(self):
        values={"EVENG_HOST":"192.0.2.1","EVENG_USERNAME":"operator","EVENG_PASSWORD":"file-only",
                "EVENG_SSL_VERIFY":"false","SECURITY_DISABLE_SSL_WARNINGS":"true","MCP_TRANSPORT":"sse"}
        result=launcher.prepare_environment({"EVENG_PASSWORD":"process-only"},values)
        self.assertEqual(result["EVENG_PASSWORD"],"process-only")
        self.assertEqual(result["EVENG_SSL_VERIFY"],"false")
        self.assertEqual(result["SECURITY_DISABLE_SSL_WARNINGS"],"true")
        self.assertEqual(result["MCP_TRANSPORT"],"stdio")

    def test_empty_process_credential_cannot_silently_restore_file_secret(self):
        values={"EVENG_HOST":"192.0.2.1","EVENG_USERNAME":"operator","EVENG_PASSWORD":"file-only"}
        with self.assertRaises(launcher.ConfigurationError):
            launcher.prepare_environment({"EVENG_PASSWORD":""},values)


if __name__=="__main__":unittest.main()
