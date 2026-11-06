"""Offline replay over signed API fixtures; no host capture or live latency.

The application/journal/registry verification is real test code. OS custody and
reference-clock reports are constructed fixtures. Public roster keys below are
reserved separately from the replay using those verified source projections;
no private role, intent, phase, oracle or accuracy label is supplied.
"""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(LAB/"deployment/corporate-services-v3"))
import test_api_capture_admission_v3 as fixture
import api_capture_admission_v3 as api
import development_replay_v3 as replay


class ReservationFixture:
    def __init__(self, source_test):
        self.source_test = source_test;self.blobs = {}
        self.value = {"schema_version":3, "kind":replay.RESERVATION_KIND, "mode":replay.MODE,
            "run":{"run_id":"fixture-run", "reference_clock_id":"fixture-clock", "run_origin_epoch":100., "window_seconds":2.},
            "tick_count":6, "roster":[], "sources":[], "blobs":{}, "schedule":[]}
        self.source = None

    def put(self, name, raw):
        self.blobs[name] = raw;self.value["blobs"][name] = replay.sha(raw);return name

    def checkpoint(self, checkpoint_id, files, pairs):
        if self.source is None:
            raw = files["profile.json"]
            self.source = {"source_id":"API", "family":"api", "profile_blob":self.put("api/profile.json",raw),
                "profile_raw_sha256":replay.sha(raw), "profile_canonical_sha256":replay.sha(api.canonical(json.loads(raw))), "checkpoints":[]}
            self.value["sources"].append(self.source)
        inventory = {name:replay.sha(raw) for name,raw in files.items()}
        checkpoint = {"checkpoint_id":checkpoint_id, "series_files":{}, "clock_pairs":[], "input_inventory_sha256":None}
        for name, raw in files.items():
            checkpoint["series_files"][name] = (self.source["profile_blob"] if name == "profile.json" else
                self.put("api/"+checkpoint_id+"/"+name,raw))
        for ordinal, (clock,receipt) in enumerate(pairs):
            checkpoint["clock_pairs"].append({"asset_id":"INTERNAL",
                "clock_blob":self.put(f"api/{checkpoint_id}/clock-{ordinal}.json",clock),
                "receipt_blob":self.put(f"api/{checkpoint_id}/clock-receipt-{ordinal}.json",receipt)})
            names = ("clock.json", "clock-receipt.json") if ordinal == 0 else (
                "clock-extra-%04d.json"%ordinal, "clock-receipt-extra-%04d.json"%ordinal)
            inventory.update({name:replay.sha(raw) for name,raw in zip(names,(clock,receipt))})
        checkpoint["input_inventory_sha256"] = replay.sha(api.canonical(inventory))
        self.source["checkpoints"].append(checkpoint)
        return checkpoint

    def roster(self, records):
        for index, record in enumerate(records):
            self.value["roster"].append({"roster_id":"session-"+str(index), "source_id":"API",
                "identity":{"source_family":"api", "session_source_epoch":record["source_epoch"],
                    **{k:record[k] for k in ("public_entity_id", "server_session_id", "target_scope_id")}},
                "observation_start_epoch":100., "observation_end_epoch":112.,
                "session_open_interval_epoch":[101.,101.], "session_end_interval_epoch":None})

    def schedule(self, *callbacks):
        ticks = [{"kind":"tick", "tick_index":index, "emitted_at_epoch":102.+2*index} for index in range(6)]
        self.value["schedule"] = sorted([*ticks,*callbacks], key=lambda item:item.get("pipeline_observed_epoch", item.get("emitted_at_epoch")))

    def run(self, **changes):
        raw = replay.canonical(self.value)
        return replay.replay_reserved(raw, changes.get("blobs",self.blobs), expected_reservation_raw_sha256=replay.sha(raw))


def callback(checkpoint="first", *, admitted=106., observed=106.1):
    return {"kind":"source_callback", "source_id":"API", "checkpoint_id":checkpoint,
        "admitted_at_epoch":admitted, "pipeline_observed_epoch":observed}


class DevelopmentReplayV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.APICaptureAdmissionV3Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):fixture.APICaptureAdmissionV3Tests.tearDownClass()

    def setUp(self):
        self.source = fixture.APICaptureAdmissionV3Tests("runTest");self.source.setUp()
        self.addCleanup(self.source.doCleanups)

    def prepared(self, *, health=False):
        first = self.source.fixture.request("/healthz" if health else "/api/session")
        if not health:self.source.fixture.login(cookie=first["cookie"])
        enrolled = self.source.enrollment();args = self.source.arguments()
        files = self.source.series(enrolled,[args]);builder = ReservationFixture(self.source)
        builder.checkpoint("first",files,[(args[1],args[3])])
        records = api.APIAsOfAdmissionV3(enrolled).ingest(self.source.series_batch(files,args,enrolled), admitted_at_epoch=106.)
        builder.roster([record.authorized_record() for record in records]);builder.schedule(callback())
        return builder

    def test_actual_protected_API_to_windows_features_and_every_registered_tick(self):
        builder = self.prepared();result = builder.run();record = result.authorized_record();logical = record["logical_result"]
        self.assertEqual(len(result.admissions()),2)
        self.assertTrue(all(type(value) is api.AdmittedAPIEventV3 for value in result.admissions()))
        self.assertEqual(len(result.windows()),2);self.assertEqual(len(result.feature_proposals()),2)
        self.assertEqual(logical["refusals"],[])
        self.assertEqual(len(logical["registered_ticks"]),6)
        early = logical["registered_ticks"][0]["roster_opportunities"]
        self.assertTrue(all(item["status"] == "no_window" and item["source_status_at_scheduled_cutoff"] == "missing" for item in early))
        active = logical["registered_ticks"][3]["roster_opportunities"]
        self.assertTrue(all(item["status"] == "activity" for item in active))
        self.assertEqual(logical["admissions"][0]["occurred_epoch"],101.)
        self.assertEqual(logical["admissions"][0]["raw_receipt_epoch"],103.)
        self.assertEqual(logical["admissions"][0]["proof_complete_epoch"],106.)
        self.assertEqual(logical["windows"][0]["scheduled_decision_epoch"],108.)
        self.assertEqual(logical["mode"],"counterfactual_offline_replay")
        self.assertFalse(logical["interpretation"]["model_fitted"])
        self.assertFalse(logical["accounting"]["private_oracle_loaded"])
        self.assertTrue(all(not item["mapped_to_experiment_reference_clock"] and item["processing_elapsed_ns"] >= 0
                            for item in record["execution_trace"]))
        self.assertEqual(builder.run().authorized_record()["logical_result_sha256"],record["logical_result_sha256"])

    def test_source_clock_pending_can_complete_later_without_backfilling_ticks(self):
        self.source.fixture.request();enrolled = self.source.enrollment();args = self.source.arguments()
        files = self.source.series(enrolled,[args]);builder = ReservationFixture(self.source)
        builder.checkpoint("pending",files,[]);builder.checkpoint("complete",files,[(args[1],args[3])])
        records = api.APIAsOfAdmissionV3(enrolled).ingest(self.source.series_batch(files,args,enrolled), admitted_at_epoch=106.)
        builder.roster([item.authorized_record() for item in records])
        builder.schedule(callback("pending",admitted=103.,observed=103.1),callback("complete"))
        logical = builder.run().authorized_record()["logical_result"]
        self.assertEqual([item["status"] for item in logical["callbacks"]],["pending","verified"])
        pending_tick = logical["registered_ticks"][1]["roster_opportunities"][0]
        self.assertEqual(pending_tick["status"],"no_window")
        self.assertEqual(pending_tick["source_status_at_scheduled_cutoff"],"pending")
        self.assertTrue(pending_tick["pending_is_not_attributed_to_this_session"])
        self.assertEqual(logical["registered_ticks"][3]["roster_opportunities"][0]["status"],"activity")
        self.assertEqual(logical["admissions"][0]["raw_receipt_epoch"],103.)
        self.assertEqual(logical["admissions"][0]["proof_complete_epoch"],106.)

    def test_late_old_same_session_prefix_changes_only_later_output(self):
        first = self.source.fixture.request();enrolled = self.source.enrollment();initial = self.source.arguments()
        builder = ReservationFixture(self.source)
        builder.checkpoint("first",self.source.series(enrolled,[initial]),[(initial[1],initial[3])])
        first_records = api.APIAsOfAdmissionV3(enrolled).ingest(self.source.batch(enrolled,initial), admitted_at_epoch=106.)
        builder.roster([first_records[0].authorized_record()])
        self.source.fixture.request(cookie=first["cookie"]);latest = self.source.arguments(received=110.)
        builder.checkpoint("later",self.source.series(enrolled,[initial,latest]),[(latest[1],latest[3])])
        builder.schedule(callback(),callback("later",admitted=110.,observed=110.1))
        logical = builder.run().authorized_record()["logical_result"]
        self.assertEqual(len(logical["admissions"]),2)
        self.assertEqual([item["raw_receipt_epoch"] for item in logical["admissions"]],[103.,110.])
        self.assertEqual([item["occurred_epoch"] for item in logical["admissions"]],[101.,101.])
        self.assertEqual([item["window_index"] for item in logical["windows"]],[3,5])
        self.assertEqual([item["activity_count"] for item in logical["windows"]],[1,1])

    def test_future_even_unused_clock_is_refused_without_claiming_no_attack(self):
        builder = self.prepared();source = self.source;enrolled = source.enrollment();args = source.arguments()
        # New independently acquired wider clock would be unused because the
        # original already covers this prefix, but its future receipt is barred.
        clock = json.loads(args[1]);clock["samples"][1] = {"reference_before_epoch":115.,"native_epoch":115.,"reference_after_epoch":115.}
        clock["valid_raw_end_epoch"] = 115.;raw = api.canonical(clock)
        receipt = json.loads(args[3]);receipt.update(sha256=api.sha(raw),bytes=len(raw),reference_before_epoch=140.,reference_received_epoch=140.)
        builder = ReservationFixture(source)
        builder.checkpoint("first",source.series(enrolled,[args]),[(args[1],args[3]),(raw,api.canonical(receipt))])
        builder.schedule(callback());logical = builder.run().authorized_record()["logical_result"]
        self.assertEqual(logical["callbacks"][0]["status"],"refused")
        self.assertEqual(logical["refusals"][0]["reason"],"future_acquisition_in_counterfactual_callback")
        self.assertFalse(logical["admissions"]);self.assertEqual(len(logical["registered_ticks"]),6)
        self.assertFalse(logical["accounting"]["healthy_idle_proved"])

    def test_missing_or_corrupt_reserved_blob_is_explicit_not_healthy_idle(self):
        builder = self.prepared();name = builder.source["profile_blob"]
        for mode in ("missing","corrupt"):
            with self.subTest(mode=mode):
                blobs = dict(builder.blobs)
                if mode == "missing":del blobs[name]
                else:blobs[name] += b"tampered"
                logical = builder.run(blobs=blobs).authorized_record()["logical_result"]
                self.assertFalse(logical["admissions"])
                self.assertEqual(logical["callbacks"][0]["status"],"refused")
                self.assertEqual(logical["accounting"]["registered_ticks"],6)
                self.assertFalse(logical["accounting"]["healthy_idle_proved"])

    def test_sessionless_source_inventory_does_not_create_a_roster_sid_or_q0(self):
        logical = self.prepared(health=True).run().authorized_record()["logical_result"]
        self.assertEqual(logical["callbacks"][0]["sessionless_record_count"],1)
        self.assertFalse(logical["admissions"]);self.assertFalse(logical["windows"])
        self.assertFalse(logical["registered_public_roster"])
        self.assertEqual(len(logical["registered_ticks"]),6)

    def test_external_pin_private_fields_and_incomplete_tick_schedule_are_refused(self):
        builder = self.prepared();raw = replay.canonical(builder.value)
        with self.assertRaisesRegex(replay.ReplayError,"external_reservation"):
            replay.replay_reserved(raw,builder.blobs,expected_reservation_raw_sha256="0"*64)
        for changed in ("private", "missing_tick", "duplicate_checkpoint", "path"):
            with self.subTest(changed=changed):
                value = copy.deepcopy(builder.value)
                if changed == "private":value["roster"][0]["phase"] = "q0"
                elif changed == "missing_tick":value["schedule"].pop()
                elif changed == "duplicate_checkpoint":value["schedule"].insert(-1,callback())
                else:value["sources"][0]["profile_blob"] = "../unreserved.json"
                raw = replay.canonical(value)
                with self.assertRaises(replay.ReplayError):
                    replay.replay_reserved(raw,builder.blobs,expected_reservation_raw_sha256=replay.sha(raw))

    def test_report_and_source_capabilities_are_not_constructed_by_json_claims(self):
        builder = self.prepared();result = builder.run();original = result.authorized_record()
        modified = result.authorized_record();modified["logical_result"]["admissions"].clear()
        self.assertEqual(result.authorized_record(),original)
        with self.assertRaisesRegex(replay.ReplayError,"protected_replay_factory"):
            replay.DevelopmentReplayV3(original,(),(),())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name,raw in builder.blobs.items():
                path = root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            self.assertEqual(replay.read_reserved_blobs(root,builder.value),builder.blobs)

    def test_pipeline_refusal_retains_every_original_sealed_admission(self):
        builder = self.prepared()
        # Actual source verification still runs. Only the downstream software
        # boundary is made unavailable, so source facts must not disappear.
        with patch.object(replay.CausalAdmissionWindowsV3,"ingest",side_effect=ValueError("synthetic boundary refusal")):
            result = builder.run()
        logical = result.authorized_record()["logical_result"]
        self.assertEqual(len(result.admissions()),2)
        self.assertEqual(logical["callbacks"][0]["admitted_count"],2)
        self.assertEqual(sum(item["stage"] == "scheduler_boundary" for item in logical["refusals"]),2)
        self.assertEqual(len(logical["registered_ticks"]),6)
        self.assertFalse(result.windows())

    def test_duplicate_public_session_cannot_inflate_registered_opportunity_denominator(self):
        builder = self.prepared();duplicate = copy.deepcopy(builder.value["roster"][0])
        duplicate["roster_id"] = "different-name-same-actual-session";builder.value["roster"].append(duplicate)
        with self.assertRaisesRegex(replay.ReplayError,"unique_source_scoped_roster"):
            builder.run()

    def test_decision_anchor_exposure_is_distinct_from_a_partially_overlapping_window(self):
        builder = self.prepared()
        for item in builder.value["roster"]:item["observation_end_epoch"] = 101.
        logical = builder.run().authorized_record()["logical_result"]
        for opportunity in logical["registered_ticks"][0]["roster_opportunities"]:
            self.assertTrue(opportunity["window_overlaps_observation_horizon"])
            self.assertFalse(opportunity["decision_within_observation_horizon"])
            self.assertEqual(opportunity["status"],"outside_registered_observation_horizon")
        self.assertEqual(len(logical["windows"]),2)  # Retain observations outside the registered decision exposure.

    def test_lifetime_brackets_reject_impossible_order_but_do_not_infer_close_at_horizon(self):
        builder = self.prepared()
        builder.value["roster"][0].update(session_open_interval_epoch=[110.,111.],session_end_interval_epoch=[104.,105.])
        with self.assertRaisesRegex(replay.ReplayError,"lifetime_brackets_impossible"):
            builder.run()
        builder.value["roster"][0].update(session_open_interval_epoch=[99.,100.],session_end_interval_epoch=[114.,115.])
        logical = builder.run().authorized_record()["logical_result"]
        self.assertEqual(logical["registered_public_roster"][0]["session_end_interval_epoch"],[114.,115.])
        self.assertFalse(logical["registered_ticks"][-1]["roster_opportunities"][0]["observation_horizon_is_session_close"])

    def test_offline_CLI_reads_only_reserved_relative_files_and_exports_exclusively(self):
        builder = self.prepared()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary);inputs = root/"inputs";inputs.mkdir()
            for name,raw in builder.blobs.items():
                path = inputs/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
            raw = replay.canonical(builder.value);reservation = root/"reservation.json";reservation.write_bytes(raw)
            output = root/"reviewable-result"
            command = [sys.executable,"-B",str(Path(replay.__file__)),"--reservation",str(reservation),
                "--reservation-sha256",replay.sha(raw),"--input-root",str(inputs),"--output",str(output)]
            first = subprocess.run(command,capture_output=True,timeout=30)
            self.assertEqual(first.returncode,0,first.stderr.decode())
            manifest = json.loads(first.stdout)
            self.assertFalse(manifest["measured_live_inference"])
            saved = (output/"development-replay-v3.json").read_bytes()
            self.assertEqual(json.loads(saved)["logical_result_sha256"],manifest["logical_result_sha256"])
            again = subprocess.run(command,capture_output=True,timeout=30)
            self.assertNotEqual(again.returncode,0)
            self.assertEqual((output/"development-replay-v3.json").read_bytes(),saved)


class NativePositiveDevelopmentReplayV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tests import test_native_v3a_positive_records as native_fixture
        cls.native_fixture = native_fixture
        native_fixture.NativePositiveRecordsV3aTests.setUpClass()

    @classmethod
    def tearDownClass(cls):cls.native_fixture.NativePositiveRecordsV3aTests.tearDownClass()

    def setUp(self):
        self.source = self.native_fixture.NativePositiveRecordsV3aTests("runTest");self.source.setUp()
        self.addCleanup(self.source.doCleanups)

    def prepared(self, *, pending_first=False):
        source = self.source;f = source.f;T = self.native_fixture.T
        sequence = [("DMZ",source.snapshot("DMZ"),T+2.1),("INTERNAL",source.snapshot("INTERNAL"),T+2.2)]
        files = f.series(sequence)
        clocks = f.clocks(when=T+4 if pending_first else T+2.6)
        batch = f.batch(files,clocks);enrolled = f.enrollment()
        records = self.native_fixture.evidence.NativeV3AsOfAdmission(enrolled).ingest(batch,
            admitted_at_epoch=T+4.1 if pending_first else T+2.7)
        builder = ReservationFixture(None)
        builder.value.update(run={"run_id":"software-fixture", "reference_clock_id":"fixture-clock", "run_origin_epoch":T-.2,"window_seconds":2.},
            tick_count=4,roster=[],sources=[],blobs={},schedule=[])
        profile = files["profile.json"]
        descriptor = {"source_id":"native", "family":"native_delegated", "profile_blob":builder.put("native/profile.json",profile),
            "profile_raw_sha256":replay.sha(profile), "profile_canonical_sha256":replay.sha(self.native_fixture.c.canonical(json.loads(profile))),"checkpoints":[]}
        builder.value["sources"].append(descriptor)
        def checkpoint(name, include_clocks):
            result = {"checkpoint_id":name,"series_files":{},"clock_pairs":[],"input_inventory_sha256":None}
            inventory = {member:replay.sha(raw) for member,raw in files.items()}
            for member,raw in files.items():
                result["series_files"][member] = descriptor["profile_blob"] if member == "profile.json" else builder.put("native/"+name+"/"+member,raw)
            if include_clocks:
                for asset,pairs in clocks.items():
                    for ordinal,(clock,receipt) in enumerate(pairs):
                        result["clock_pairs"].append({"asset_id":asset,
                            "clock_blob":builder.put(f"native/{name}/clock-{asset}-{ordinal}.json",clock),
                            "receipt_blob":builder.put(f"native/{name}/receipt-clock-{asset}-{ordinal}.json",receipt)})
                        inventory.update({f"clock-{asset}-{ordinal:03}.json":replay.sha(clock),f"clock-receipt-{asset}-{ordinal:03}.json":replay.sha(receipt)})
            result["input_inventory_sha256"] = replay.sha(self.native_fixture.c.canonical(inventory))
            descriptor["checkpoints"].append(result)
        if pending_first:checkpoint("pending",False)
        checkpoint("complete",True)
        identities = {}
        for item in records:
            record = item.authorized_record();identity = {"source_family":"native_delegated","session_source_epoch":record["source_epoch"],
                **{key:record[key] for key in ("public_entity_id","server_session_id","target_scope_id")}}
            identities[json.dumps(identity,sort_keys=True)] = identity
        for ordinal,identity in enumerate(identities.values()):
            builder.value["roster"].append({"roster_id":"native-session-"+str(ordinal),"source_id":"native","identity":identity,
                "observation_start_epoch":T-.2,"observation_end_epoch":T+7.8,
                "session_open_interval_epoch":None,"session_end_interval_epoch":None})
        schedule = [{"kind":"tick","tick_index":index,"emitted_at_epoch":T+1.8+2*index} for index in range(4)]
        if pending_first:schedule.append({"kind":"source_callback","source_id":"native","checkpoint_id":"pending","admitted_at_epoch":T+2.3,"pipeline_observed_epoch":T+2.4})
        schedule.append({"kind":"source_callback","source_id":"native","checkpoint_id":"complete",
            "admitted_at_epoch":T+4.1 if pending_first else T+2.7,"pipeline_observed_epoch":T+4.2 if pending_first else T+2.8})
        builder.value["schedule"] = sorted(schedule,key=lambda item:item.get("pipeline_observed_epoch",item.get("emitted_at_epoch")))
        return builder

    def test_ordinary_no_EOE_positive_source_runs_exact_protected_native_path(self):
        result = self.prepared().run();logical = result.authorized_record()["logical_result"]
        authority = self.native_fixture.evidence.AdmittedNativeDelegatedEventV3
        self.assertTrue(all(type(item) is authority for item in result.admissions()))
        self.assertEqual(len(logical["registered_public_roster"]),2)
        self.assertEqual(len(result.windows()),2);self.assertEqual(len(result.feature_proposals()),2)
        self.assertEqual(logical["refusals"],[])
        self.assertEqual(sum(window["activity_count"] for window in logical["windows"]),9)
        self.assertEqual(sum(window["context_update_count"] for window in logical["windows"]),1)
        child = next(row for row in logical["feature_proposals"] if row["identity"]["target_scope_id"] == "INTERNAL")
        self.assertEqual(child["numeric_features"]["event_count"],5.)
        self.assertEqual(child["numeric_features"]["native_collection_action_count"],1.)
        self.assertFalse(logical["interpretation"]["state_or_intent_labels_assigned"])

    def test_native_source_pending_without_clock_is_not_guessed_into_a_session(self):
        logical = self.prepared(pending_first=True).run().authorized_record()["logical_result"]
        self.assertEqual(logical["callbacks"][0]["admitted_count"],0)
        self.assertTrue(logical["callbacks"][0]["pending"])
        self.assertEqual(logical["callbacks"][0]["candidate_proof_status"],"pending_candidates")
        for opportunity in logical["registered_ticks"][1]["roster_opportunities"]:
            self.assertEqual(opportunity["status"],"no_window")
            self.assertTrue(opportunity["pending_is_not_attributed_to_this_session"])
            self.assertGreater(opportunity["source_pending_at_scheduled_cutoff"],0)
        self.assertEqual(len(logical["registered_ticks"][2]["window_ids"]),2)


if __name__ == "__main__":unittest.main()
