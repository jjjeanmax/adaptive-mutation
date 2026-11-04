"""Future campaign fixtures with real signatures; no EVE or activity."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest

import test_reschedule_registries as fixtures

HERE = Path(__file__).parents[1]/"deployment/corporate-cohort"
spec = importlib.util.spec_from_file_location("campaign_fixture", HERE/"publish_campaign.py")
campaign = importlib.util.module_from_spec(spec);spec.loader.exec_module(campaign)


class CampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.RegistryScheduleTests.setUpClass();cls.fixture = fixtures.RegistryScheduleTests()
    @classmethod
    def tearDownClass(cls):fixtures.RegistryScheduleTests.tearDownClass()

    def publish(self, name, *, inspected=None, start=None, issued=None):
        f = self.fixture;start = time.time()+600 if start is None else start
        return campaign._publish_checked(f.materials, f.root/name, f.manifest_pin,
            start_epoch=start, issued_epoch=time.time() if issued is None else issued, openssl=f.openssl,
            inspected=f.inspected() if inspected is None else inspected)

    def test_one_future_window_fixed_order_real_signatures_same_scopes_and_old_bytes(self):
        f = self.fixture;before = {p.relative_to(f.materials).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns) for p in f.materials.rglob("*") if p.is_file()}
        start = time.time()+600;result = self.publish("campaign-valid", start=start);output = Path(result["output"])
        self.assertEqual(result["status"], "new_future_registry_campaign_published_not_activated")
        receipt = json.loads((output/"public-receipt.json").read_bytes())
        self.assertEqual(receipt["schedule_mode"], "ordered_cases_shared_authorization_window")
        self.assertEqual(receipt["case_order"], [f"{s}-{n:02d}" for s in ("tr", "va", "te") for n in range(1,14)])
        self.assertEqual(receipt["end_epoch"], start+3600);self.assertFalse(receipt["activation_or_traffic_performed"])
        self.assertTrue(receipt["no_concurrent_case_observations"]);self.assertEqual(receipt["new_identities_or_keys"], 0)
        for identifier in receipt["case_order"]:
            raw = (output/f"registries/{identifier}.json").read_bytes();current = json.loads(raw)["payload"]
            old = json.loads((f.materials/f"registries/{identifier}.json").read_bytes())["payload"]
            campaign.authz.verify_registry(raw, f.public, expected_issuer=f.receipt["issuer_id"], expected_public_key_sha256=f.receipt["authorization_issuer_public_key_sha256"])
            self.assertEqual(current["subjects"], old["subjects"]);self.assertNotEqual(current["registry_id"], old["registry_id"])
            self.assertEqual([t["scopes"] for t in current["tickets"]], [t["scopes"] for t in old["tickets"]])
            self.assertTrue(all((t["valid_from_epoch"], t["valid_until_epoch"]) == (start, start+3600) for t in current["tickets"]))
            self.assertFalse({"state", "state_label", "scenario", "partition", "case_id"} & set(current))
            plan = json.loads((output/f"operator-cases/{identifier}.json").read_bytes())
            self.assertEqual((plan["scheduled_start_epoch"], plan["scheduled_end_epoch"]), (start, start+3600))
        for split in ("tr", "va", "te"):
            self.assertEqual((output/f"registries/{split}-05.json").read_bytes(), (output/f"registries/{split}-13.json").read_bytes())
        self.assertEqual(before, {p.relative_to(f.materials).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns) for p in f.materials.rglob("*") if p.is_file()})
        self.assertFalse(any(p.suffix == ".key" for p in output.rglob("*")))
        registry = campaign.authz.verify_registry((output/"registries/tr-05.json").read_bytes(), f.public, expected_issuer=f.receipt["issuer_id"], expected_public_key_sha256=f.receipt["authorization_issuer_public_key_sha256"])
        def active(at):return campaign.authz.assess_context(registry, authenticated_principal="qa_tr", asset_id="DMZ", operation="inventory", server_epoch=at).source_context["window_valid"]
        self.assertFalse(active(start-.1));self.assertTrue(active(start+1));self.assertFalse(active(start+3600))

    def test_past_or_wrong_scope_refuses_before_any_output(self):
        f = self.fixture
        with self.assertRaises(ValueError):self.publish("past-campaign", start=100., issued=200.)
        self.assertFalse((f.root/"past-campaign").exists())
        inspected = copy.deepcopy(f.inspected());record = inspected[3]["tr-01"][0]
        record["tickets"][0]["scopes"] = [{"asset_id": "DMZ", "operation": "inventory", "route": None, "method": None}]
        with self.assertRaises(ValueError):self.publish("wrong-scope-campaign", inspected=inspected)
        self.assertFalse((f.root/"wrong-scope-campaign").exists())

    def test_default_no_writes_and_apply_refuses_non_eve_host(self):
        output = self.fixture.root/"unused-campaign"
        result = subprocess.run([sys.executable, str(HERE/"publish_campaign.py"), "--output", str(output)], check=True, capture_output=True)
        self.assertEqual(json.loads(result.stdout)["status"], "plan_only_no_writes");self.assertFalse(output.exists())
        with self.assertRaises(ValueError):campaign.publish_campaign(self.fixture.materials, output, time.time()+600, expected_materials_manifest_sha256=self.fixture.manifest_pin)


if __name__ == "__main__":unittest.main()
