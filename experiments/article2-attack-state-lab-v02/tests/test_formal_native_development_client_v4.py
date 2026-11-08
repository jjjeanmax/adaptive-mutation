"""Formal namespace integration with the unchanged client; software-only data."""
import ast
import base64
import copy
from dataclasses import replace
import hashlib
from pathlib import Path
import shlex
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zlib

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "deployment/eve-ng-operator"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import formal_native_development_client_v4 as adapter
import test_formal_actor_provisioning_v4 as material_fixture
import test_native_development_client_v4d as client_fixture


class FormalNativeClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        material_fixture.FormalActorProvisioningTests.setUpClass()
        cls.materials = material_fixture.FormalActorProvisioningTests()

    def inputs(self, part="train"):
        request = self.materials.request(part)
        return copy.deepcopy(self.materials.plan), request, self.materials.part_bindings(part)

    def reservation(self, part="train", *, inputs=None, actor_id=None):
        cohort, request, bindings = inputs or self.inputs(part)
        actor = next(a for a in request["actors"] if a["channel"] == "native")
        return adapter.reservation_from_actual_part(cohort, request, bindings,
            expected_request_canonical_sha256=adapter.formal.sha(adapter.formal.canonical(request)),
            expected_bindings_canonical_sha256=adapter.formal.sha(adapter.formal.canonical(bindings)),
            actor_id=actor["actor_id"] if actor_id is None else actor_id,
            run_id="software-only-new-run", source_receipt_sha256="e" * 64,
            actions=("inventory", "inventory", "remote_inventory", "remote_read_fixture"), interval_seconds=2.02)

    def test_all_four_exact_paths_match_provisioner_and_never_DEV(self):
        for part in adapter.formal.PARTS:
            with self.subTest(part=part):
                cohort, request, bindings = self.inputs(part)
                r = self.reservation(part, inputs=(cohort, request, bindings))
                actor = next(a for a in request["actors"] if a["actor_id"] == r.actor_id)
                self.assertEqual(r.credentials_directory, adapter.formal.actor_root(request, actor).as_posix())
                self.assertEqual(r.credentials_directory,
                    "/home/lab02/.config/lab02-corporate-formal-v4/" + cohort["plan_id"] + "/" + part + "/" + r.actor_id)
                self.assertNotIn("lab02-corporate-cohort-v4", r.credentials_directory)
                self.assertIs(r.validate(), r)

    def test_DEV_HTTP_foreign_and_cross_part_actors_are_refused(self):
        cohort, request, bindings = self.inputs()
        dev_actor = next(a["actor_id"] for c in cohort["components"] if c["partition"] == "development"
                         for a in c["actors"] if a["channel"] == "native")
        other = self.inputs("calibration")[1]
        wrong = [dev_actor, next(a["actor_id"] for a in request["actors"] if a["channel"] == "HTTP"),
                 next(a["actor_id"] for a in other["actors"] if a["channel"] == "native"), "../client.key"]
        for actor_id in wrong:
            with self.subTest(actor_id=actor_id), self.assertRaises(ValueError):
                self.reservation(inputs=(cohort, request, bindings), actor_id=actor_id)

    def test_canonical_contract_rejects_path_escape_DEV_and_extra_path_override(self):
        r = self.reservation()
        for name, value in (("plan_id", "../plan"), ("plan_id", "C:\\plan"),
                            ("partition", "development"), ("partition", "../train"),
                            ("actor_id", "../actor")):
            changed = adapter.formal.planner.strict(r.formal_contract_raw)
            changed[name] = value
            raw = adapter.formal.canonical(changed)
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                replace(r, formal_contract_raw=raw, formal_contract_sha256=hashlib.sha256(raw).hexdigest()).validate()
        changed = adapter.formal.planner.strict(r.formal_contract_raw)
        changed["credentials_directory"] = "/home/lab02/.config/lab02-corporate-cohort-v4/" + r.actor_id
        raw = adapter.formal.canonical(changed)
        with self.assertRaisesRegex(ValueError, "closed_canonical"):
            replace(r, formal_contract_raw=raw, formal_contract_sha256=hashlib.sha256(raw).hexdigest()).validate()
        with self.assertRaises(ValueError): replace(r, formal_contract_raw=r.formal_contract_raw + b"\n").validate()

    def test_complete_request_binding_inventory_and_actor_ownership_remain_mandatory(self):
        values = self.inputs(); cohort, request, bindings = values
        left = next(a for a in request["actors"] if a["channel"] == "native")
        right = next(a for a in request["actors"] if a["channel"] == "native" and
                     a["approved_role"] == left["approved_role"] and a["component_id"] != left["component_id"])
        left["component_id"], right["component_id"] = right["component_id"], left["component_id"]
        with self.assertRaisesRegex(ValueError, "actor_ownership_differs"):
            self.reservation(inputs=values)
        values = self.inputs(); values[2].pop()
        with self.assertRaisesRegex(ValueError, "complete_actual_actor_roster"):
            self.reservation(inputs=values)
        values = self.inputs(); r = self.reservation(inputs=values)
        for change in (dict(actor_id="other-actor"), dict(component_id="other-component"),
                       dict(principal="other-principal"), dict(certificate_DER_sha256="a" * 64),
                       dict(public_key_sha256="b" * 64)):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "graft"):
                replace(r, **change).validate()

    def test_changed_request_or_material_pin_is_rejected(self):
        cohort, request, bindings = self.inputs()
        common = dict(expected_request_canonical_sha256=adapter.formal.sha(adapter.formal.canonical(request)),
            expected_bindings_canonical_sha256=adapter.formal.sha(adapter.formal.canonical(bindings)),
            actor_id=next(a["actor_id"] for a in request["actors"] if a["channel"] == "native"),
            run_id="software-only", source_receipt_sha256="e" * 64)
        for key in ("expected_request_canonical_sha256", "expected_bindings_canonical_sha256"):
            bad = dict(common, **{key: "0" * 64})
            with self.subTest(key=key), self.assertRaises(ValueError):
                adapter.reservation_from_actual_part(cohort, request, bindings, **bad)

    def test_inherited_wrapper_passes_formal_path_to_actual_frozen_activity_body(self):
        r = self.reservation()
        program = adapter.build_client_program(r, "software-boot", "a" * 32)
        tree = ast.parse(program)
        values = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
                  if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
                  and n.targets[0].id in ("CREDENTIALS", "CODE", "ACTIONS", "INTERVAL_SECONDS")}
        self.assertEqual(values["CREDENTIALS"], r.credentials_directory)
        activity = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "activity")
        native = ModuleType("native_client_v3"); native.run = Mock(return_value=["software-only"])
        namespace = dict(values)
        import pathlib
        namespace.update(pathlib=pathlib, sys=SimpleNamespace(dont_write_bytecode=False, path=[]))
        exec(compile(ast.Module(body=[activity], type_ignores=[]), "<unchanged-D-activity>", "exec"), namespace)
        with patch.dict(sys.modules, native_client_v3=native):
            self.assertEqual(namespace["activity"](), ["software-only"])
        native.run.assert_called_once_with("10.10.20.10", Path(r.credentials_directory), list(r.actions),
                                           interval_seconds=r.interval_seconds)
        self.assertIn(adapter.client.PHASE_RUNTIME_SOURCE, program)
        self.assertNotIn("lab02-corporate-cohort-v4/", program)

    def test_real_inherited_start_frame_uses_formal_path_and_preserves_D_timers(self):
        v = adapter.FormalNativeDevelopmentClientV4.__new__(adapter.FormalNativeDevelopmentClientV4)
        original = client_fixture.ClientV4dTests().controller()
        v.__dict__.update(original.__dict__)
        v.reservation = self.reservation(); v.console = client_fixture.Console(v)
        result = v.start(); frame = v.channel.frames[0]
        self.assertIn(b"--kill-after=2 55s", frame)
        token = next(x for x in shlex.split(frame.decode()) if x.startswith("import base64,zlib;exec"))
        call = next(n for n in ast.walk(ast.parse(token)) if isinstance(n, ast.Call) and
                    isinstance(n.func, ast.Attribute) and n.func.attr == "b64decode")
        program = zlib.decompress(base64.b64decode(ast.literal_eval(call.args[0]))).decode()
        self.assertIn(repr(v.reservation.credentials_directory), program)
        self.assertNotIn("lab02-corporate-cohort-v4/", program)
        self.assertEqual(result["timer_contract"], adapter.client.TIMER_CONTRACT)
        self.assertIs(adapter.FormalNativeDevelopmentClientV4.release, adapter.client.NativeDevelopmentClientV4d.release)
        self.assertIs(adapter.FormalNativeDevelopmentClientV4.finish, adapter.client.NativeDevelopmentClientV4d.finish)

    def test_DEV_reservation_is_rejected_before_transport_and_frozen_modules_unchanged(self):
        paths = [Path(adapter.client.__file__), Path(adapter.client.base.__file__), Path(adapter.formal.__file__)]
        before = {p: p.read_bytes() for p in paths}
        eve = Mock()
        dev = client_fixture.ClientV4dTests().reservation()
        with self.assertRaisesRegex(ValueError, "explicit_formal_reservation"):
            adapter.FormalNativeDevelopmentClientV4(eve, dev)
        eve.get_transport.assert_not_called()
        with self.assertRaisesRegex(ValueError, "explicit_formal_reservation"):
            adapter.build_client_program(dev, "software-boot", "a" * 32)
        self.reservation(); adapter.build_client_program(self.reservation(), "software-boot", "a" * 32)
        self.assertEqual({p: p.read_bytes() for p in paths}, before)
        self.assertEqual(hashlib.sha256(before[paths[0]]).hexdigest(), adapter.CLIENT_SHA)
        self.assertEqual(hashlib.sha256(before[paths[2]]).hexdigest(), adapter.FORMAL_SHA)


if __name__ == "__main__":
    unittest.main()
