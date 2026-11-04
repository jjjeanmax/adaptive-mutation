"""Fixed installation scope checks only; no SSH, file installation or service use."""
import ast
import importlib.util
from pathlib import Path
import sys
import unittest
import uuid

HERE = Path(__file__).resolve().parents[1]
specification = importlib.util.spec_from_file_location("api_v2_config_install_fixture", HERE / "operator_install_config.py")
operator = importlib.util.module_from_spec(specification)
sys.path.insert(0, str(HERE))
try:specification.loader.exec_module(operator)
finally:sys.path.remove(str(HERE))


class ConfigInstallationScopeTests(unittest.TestCase):
    def test_case_environment_has_only_three_public_opaque_fields(self):
        case = str(uuid.uuid4())
        raw = operator.public_case_env(case, "independent-issuer", "a"*64)
        self.assertEqual(raw.decode().splitlines(), ["LAB02_CASE_ID="+case, "LAB02_REGISTRY_ISSUER=independent-issuer", "LAB02_PUBLIC_KEY_SHA256="+"a"*64])
        self.assertNotIn(b"password", raw);self.assertNotIn(b"state_label", raw)

    def test_case_and_issuer_injection_refuse(self):
        for case, issuer, pin in (("not-a-uuid", "issuer", "a"*64), (str(uuid.uuid4()), "issuer\nOTHER=value", "a"*64),
                                  (str(uuid.uuid4()), "issuer;command", "a"*64), (str(uuid.uuid4()), "issuer", "bad")):
            with self.subTest(issuer=issuer), self.assertRaises(ValueError):operator.public_case_env(case, issuer, pin)

    def test_embedded_native_program_only_reads_unit_state_or_reloads(self):
        tree = ast.parse(operator.REMOTE)
        commands = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "command" and node.args and isinstance(node.args[0], ast.List):
                strings = [item.value for item in node.args[0].elts if isinstance(item, ast.Constant) and isinstance(item.value, str)]
                if strings and strings[0] == "/usr/bin/systemctl":commands.append(strings[1])
        self.assertEqual(set(commands), {"show", "daemon-reload"})
        self.assertNotIn("/etc/lab02-api/server.key", operator.REMOTE)
        self.assertNotIn("issuer.key", operator.REMOTE)


if __name__ == "__main__":unittest.main()
