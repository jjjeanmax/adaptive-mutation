"""Trusted enterprise joins and unresolved NAT are tested independently of fitting."""
import copy
import json
import math
import tempfile
import unittest
from pathlib import Path
from enterprise_context import build_windows,resolve_client_address
from eve_telemetry_ingest import ingest
from telemetry_adapter import normalize_events


def event(identifier="event-a",peer="198.51.100.8",instant=.1,**extra):
    return {"event_id":identifier,"source":"http","occurred_s":instant,"received_s":instant+.05,
            "occurred_epoch":1700000000+instant,"subject_id":peer,"peer_ip":peer,
            "session_id":identifier,"request_id":identifier,"sensor_id":"edge-1",
            "target":"api.corp","route":"/items","operation":"http_request",**extra}


def binding(identifier="event-a",principal="employee-a",**extra):
    return {"verified":True,"authority":"iam","namespace":"corp",
            "valid_from_epoch":1700000000,"valid_until_epoch":1700000010,
            "selector":{"event_id":identifier},"principal_id":principal,**extra}


class EnterpriseContextTests(unittest.TestCase):
    def test_two_verified_clients_behind_same_nat_remain_separate(self):
        rows=build_windows([event("a"),event("b")],identity_enrichment={"bindings":[
            binding("a","alice",device_id="laptop-a"),binding("b","bob",device_id="laptop-b")]})
        self.assertEqual(len(rows),2)
        self.assertNotEqual(rows[0]["family_id"],rows[1]["family_id"])
        for row in rows:
            self.assertEqual(row["correlation"]["basis"],"verified_principal_device")
            self.assertTrue(row["correlation"]["identity_verified"])
            self.assertFalse(row["correlation"]["ambiguous"])

    def test_dynamic_address_preserves_verified_principal_history(self):
        rows=build_windows([event("a",peer="198.51.100.8"),event("b",peer="203.0.113.20",instant=1.1)],
            identity_enrichment=[binding("a"),binding("b")])
        self.assertEqual(len(rows),2)
        self.assertEqual(rows[0]["family_id"],rows[1]["family_id"])
        self.assertEqual([r["window_index"] for r in rows],[0,1])

    def test_same_account_on_distinct_devices_keeps_distinct_entities(self):
        rows=build_windows([event("a"),event("b")],identity_enrichment=[
            binding("a",device_id="device-a"),binding("b",device_id="device-b")])
        self.assertEqual(len({r["family_id"] for r in rows}),2)

    def test_unresolved_nat_is_not_silently_merged_or_verified(self):
        rows=build_windows([event("a",principal_id="spoofed",device_id="spoofed"),event("b")])
        self.assertEqual(len(rows),2)
        for row in rows:
            self.assertEqual(row["correlation"]["basis"],"network_only")
            self.assertTrue(row["correlation"]["ambiguous"])
            self.assertFalse(row["events"][0]["source_context"]["identity_verified"])
            self.assertNotIn("principal_id",row["events"][0])

    def test_ip_allowlist_alone_never_verifies_identity(self):
        row=build_windows([event(source_context={"allowlisted":True,"identity_verified":True})])[0]
        self.assertFalse(row["correlation"]["identity_verified"])
        self.assertTrue(row["events"][0]["source_context"]["allowlisted"])
        self.assertFalse(row["events"][0]["source_context"]["identity_verified"])
        with self.assertRaisesRegex(ValueError,"IP alone"):
            build_windows([event()],identity_enrichment=[binding(selector={"source_ip":"198.51.100.8"})])

    def test_verified_vpn_session_and_endpoint_device_are_distinct_scopes(self):
        vpn=binding(authority="vpn",vpn_session_id="vpn-1");vpn.pop("principal_id")
        endpoint=binding(authority="endpoint",device_id="edr-1");endpoint.pop("principal_id")
        a=build_windows([event()],identity_enrichment=[vpn])[0]
        b=build_windows([event(source="endpoint")],identity_enrichment=[endpoint])[0]
        self.assertEqual(a["correlation"]["basis"],"verified_session")
        self.assertTrue(b["correlation"]["identity_verified"])
        self.assertNotEqual(a["family_id"],b["family_id"])

    def test_expired_or_unverified_binding_never_grants_identity(self):
        for identity in (binding(valid_until_epoch=1700000000.05),binding(verified=False)):
            with self.subTest(binding=identity):
                self.assertTrue(build_windows([event()],identity_enrichment=[identity])[0]["correlation"]["ambiguous"])

    def test_conflicting_verified_identities_fail_closed(self):
        row=build_windows([event()],identity_enrichment=[binding(principal="alice"),binding(principal="bob")])[0]
        self.assertTrue(row["correlation"]["ambiguous"])
        self.assertIn("conflicting_verified_bindings",row["correlation"]["reasons"])

    def test_sensor_session_selector_is_bound_to_the_right_sensor(self):
        identity=binding(selector={"sensor_id":"edge-1","request_id":"a"})
        rows=build_windows([event("a"),event("b",sensor_id="untrusted-edge",request_id="a")],identity_enrichment=[identity])
        self.assertEqual(sum(r["correlation"]["identity_verified"] for r in rows),1)

    def test_same_verified_identity_joins_api_iam_flow_endpoint_observations(self):
        events=[event(str(i),source=source) for i,source in enumerate(("api","auth","flow","endpoint"))]
        original=copy.deepcopy(events)
        rows=build_windows(events,identity_enrichment=[binding(str(i),device_id="managed-a") for i in range(4)])
        self.assertEqual(len(rows),1)
        self.assertEqual(len(normalize_events(rows[0]["events"])["events"]),4)
        self.assertEqual(events,original)

    def test_invalid_event_times_and_validity_bounds_are_rejected(self):
        for changes in ({"occurred_s":math.nan},{"received_s":math.inf},{"occurred_s":-1},{"received_s":0}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):build_windows([event(**changes)])
        for identity in (binding(valid_from_epoch=math.nan),binding(valid_until_epoch=math.inf),
                         binding(valid_until_epoch=1700000000),binding(source_context={"allowlisted":"true"})):
            with self.subTest(binding=identity),self.assertRaises(ValueError):
                build_windows([event()],identity_enrichment=[identity])

    def test_relative_validity_is_explicit_and_upper_bound_is_exclusive(self):
        identity=binding(valid_from_s=0,valid_until_s=.1)
        identity.pop("valid_from_epoch");identity.pop("valid_until_epoch")
        self.assertTrue(build_windows([event()],identity_enrichment=[identity])[0]["correlation"]["ambiguous"])


class TrustedProxyTests(unittest.TestCase):
    def test_untrusted_peer_cannot_spoof_forwarded_address(self):
        result=resolve_client_address(event(forwarded_for="10.0.0.1"),["10.0.0.0/8"])
        self.assertEqual(result["client_ip"],"198.51.100.8")
        self.assertFalse(result["forwarded_used"])

    def test_trusted_chain_uses_rightmost_untrusted_hop_not_injected_prefix(self):
        raw=event(peer="10.0.0.2",forwarded_for="192.0.2.99, 198.51.100.8, 10.0.0.1")
        result=resolve_client_address(raw,["10.0.0.0/24"])
        self.assertEqual(result["client_ip"],"198.51.100.8")
        self.assertTrue(result["forwarded_used"])
        row=build_windows([raw],trusted_proxies=["10.0.0.0/24"])[0]
        self.assertFalse(row["correlation"]["identity_verified"])
        self.assertNotIn("forwarded_for",row["events"][0])

    def test_malformed_chain_and_header_only_identity_fail_closed(self):
        for forwarded in ("garbage",["198.51.100.8"],"198.51.100.8,",", ".join(["198.51.100.8"]*17)):
            result=resolve_client_address(event(peer="10.0.0.2",forwarded_for=forwarded),["10.0.0.2"])
            self.assertFalse(result["forwarded_used"])
            self.assertIn("invalid_forwarded_chain",result["reasons"])


class EnterpriseIngestTests(unittest.TestCase):
    def test_nginx_to_runtime_windows_two_clients_at_one_proxy(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"access.jsonl";output=root/"events.jsonl";windows=root/"windows.jsonl"
            source.write_text("\n".join(json.dumps({"time":1700000000.1,"remote_addr":"10.0.0.2",
                "request_id":key,"sensor_id":"edge-1","uri":"/api/items?id=1","status":200,
                "http_x_forwarded_for":"198.51.100.8"}) for key in ("a","b")),encoding="utf-8")
            identities=[binding(principal=key,selector={"sensor_id":"edge-1","request_id":key}) for key in ("a","b")]
            report=ingest([source],output,windows_output=windows,identity_enrichment=identities,trusted_proxies=["10.0.0.2"])
            rows=[json.loads(line) for line in windows.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(report["identity_correlated_windows"],2)
            self.assertEqual(len({row["family_id"] for row in rows}),2)
            self.assertTrue(all(row["correlation"]["forwarded_address_used"] for row in rows))
            self.assertTrue(all("family_id" in row and "window_index" in row and row["events"] for row in rows))

    def test_ingestion_rejects_invalid_lag_or_before_start_without_clamping(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);source=root/"access.jsonl"
            source.write_text(json.dumps({"time":1700000000,"remote_addr":"198.51.100.8","status":200}))
            for options in ({"ingest_lag_s":-1},{"ingest_lag_s":math.inf},{"run_start_epoch":math.nan},
                            {"run_start_epoch":1700000001}):
                with self.subTest(options=options),self.assertRaises(ValueError):
                    ingest([source],root/"events.jsonl",**options)


if __name__=="__main__":unittest.main()
