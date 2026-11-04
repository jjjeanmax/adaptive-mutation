"""Offline guarantees for the operator's bounded EDGE routing change."""
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "deployment/eve-ng-network/guest-policies/operator_edge_services_routing.py"


def load_helper():
    spec = importlib.util.spec_from_file_location("edge_operator_fixture", SOURCE)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"paramiko": types.ModuleType("paramiko")}):
        spec.loader.exec_module(module)
    return module


class EdgeRoutingRolloutTests(unittest.TestCase):
    def test_forwarding_reset_cannot_follow_scope_restrictions(self):
        module = load_helper()
        text = SOURCE.with_name("99-edge-services-routing.conf").read_text()
        self.assertEqual(len(module.assignments(text)), 73)
        reordered = text.replace("net.ipv4.ip_forward=1\n", "") + "net.ipv4.ip_forward=1\n"
        with self.assertRaisesRegex(ValueError, "forwarding first"):
            module.assignments(reordered)

    def test_firewall_counter_drift_is_allowed_but_rule_change_is_not(self):
        module = load_helper()
        before = {"nftables": [{"metainfo": {"version": "a"}}, {"rule": {
            "handle": 12, "expr": [{"counter": {"packets": 1, "bytes": 50}}, {"drop": None}]}}]}
        later = json.loads(json.dumps(before))
        later["nftables"][0]["metainfo"]["version"] = "b"
        later["nftables"][1]["rule"]["handle"] = 18
        later["nftables"][1]["rule"]["expr"][0]["counter"]["packets"] = 99
        self.assertEqual(module.digest(before), module.digest(later))
        later["nftables"][1]["rule"]["expr"][1] = {"accept": None}
        self.assertNotEqual(module.digest(before), module.digest(later))

    def test_rollback_closes_forwarding_and_does_not_overwrite_foreign_file(self):
        module = load_helper()
        rollback = next(node.value.value for node in ast.walk(ast.parse(module.REMOTE))
                        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "rollback" for t in node.targets)
                        and isinstance(node.value, ast.Constant))
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory); role = folder / "role.conf"; flag = folder / "forward"
            original = b"net.ipv4.ip_forward=0\n"; candidate = b"net.ipv4.ip_forward=1\n"
            (folder / "99-lab02-role.conf.before").write_bytes(original)
            code = rollback.replace("BACKUP", repr(str(folder))).replace("ROLE", repr(str(role))).replace(
                "NEW_SHA", repr(hashlib.sha256(candidate).hexdigest()))
            # Replace only this literal path in the extracted real rollback;
            # execution is confined to the temporary fixture directory.
            code = code.replace("/proc/sys/net/ipv4/ip_forward", str(flag).replace("\\", "/"))
            for current, expected, restored in ((candidate, original, True), (b"foreign\n", b"foreign\n", False)):
                role.write_bytes(current); flag.write_text("1\n")
                exec(compile(code, "rollback_fixture", "exec"), {})
                self.assertEqual(flag.read_text(), "0\n")
                self.assertEqual(role.read_bytes(), expected)
                self.assertEqual(json.loads((folder / "rollback-result.json").read_text())["file_restored"], restored)


if __name__ == "__main__":
    unittest.main()
