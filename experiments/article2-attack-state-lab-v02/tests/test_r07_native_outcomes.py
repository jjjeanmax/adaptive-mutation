"""Native outcome gates: no network, model fitting or published-result changes."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from enterprise_context import load_native_evidence, assess_native_outcomes, build_windows
from evaluator_runtime import evaluate_windows
from eve_telemetry_ingest import ingest, parse_iam_json, parse_native_outcomes, parse_journald_json
from test_r07_corporate_output import bundle


ROOT = Path(__file__).parents[1]
ORIGIN = 1700000000.


def profile():
    return json.loads((ROOT / "config/enterprise_profile_r07.json").read_text(encoding="utf-8"))


def fact(identifier, operation, *, asset="DMZ", source="endpoint", time=.1,
         result="success", session="actor-session", process="boot-pid-start", **extra):
    return {"schema_version": 1, "event_id": identifier,
            "sensor_id": f'{asset.lower()}-native-{source}', "asset_id": asset,
            "source": source, "occurred_epoch": ORIGIN+time,
            "native_record_id": identifier, "boot_id": "boot-a" if asset=="DMZ" else "boot-b",
            "execution_unit": "lab02-data-agent.service" if source=="endpoint" else "lab02-data-sshd.service",
            "operation": operation, "result": result, "session_id": session,
            "process_ref": process, **extra}


def q3_facts():
    return [fact("exec-a", "execution_context"),
            fact("discovery-a", "discovery_action", time=.2)]


def q4_facts():
    common={"source_asset_id":"DMZ", "target_asset_id":"INTERNAL",
            "connection_id":"native-connection-a", "auth_session_id":"native-logon-a"}
    return [fact("connection-a", "remote_connection", **common),
            fact("authentication-a", "remote_authentication", asset="INTERNAL", source="auth",
                 time=.2, session="target-logon", process="target-sshd-process", **common),
            fact("remote-open-a", "remote_session_open", asset="INTERNAL", source="auth",
                 time=.3, session="target-logon", process="target-sshd-process", **common)]


class NativeOutcomeTests(unittest.TestCase):
    def snapshot(self, directory, facts, *, change_manifest=None):
        directory=Path(directory);groups={}
        for event in facts:groups.setdefault(event["sensor_id"],[]).append(event)
        captures=[]
        for sensor, events in groups.items():
            name=sensor+".native.jsonl"
            path=directory/name
            path.write_text("".join(json.dumps(event)+"\n" for event in events),encoding="utf-8")
            captures.append({"sensor_id":sensor,"asset_id":events[0]["asset_id"],"source":events[0]["source"],
                             "path":name,"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
                             "captured_at_epoch":ORIGIN+5.})
        manifest={"schema_version":1,"collector_id":"lab02-target-native-collector",
                  "run_start_epoch":ORIGIN,"captures":captures}
        if change_manifest:change_manifest(manifest)
        path=directory/"collector.json"
        path.write_text(json.dumps(manifest),encoding="utf-8")
        return load_native_evidence(path,profile()),path

    def window(self, facts, index=0):
        events=[{"event_id":entry["event_id"],"source":entry["source"],
                 "operation":entry["operation"],"result":entry["result"],
                 "session_id":entry["session_id"],"target":entry.get("target_asset_id",entry["asset_id"]),
                 "occurred_s":entry["occurred_epoch"]-ORIGIN,
                 "received_s":entry["occurred_epoch"]-ORIGIN+.05} for entry in facts]
        return {"family_id":"verified-actor", "window_index":index,"clock_domain":"run_relative",
                "window_start_s":float(index),"window_end_s":float(index+1),"window_seconds":1.,
                "run_start_epoch":ORIGIN,"native_observations":copy.deepcopy(facts),
                "events":events,"correlation":{"entity_verified":True,"ambiguous":False,"basis":"verified_principal"}}

    def pipeline(self,directory,facts,*,origin=ORIGIN,duplicate_receipt=False):
        """Exercise parse -> ingest -> identity windows -> normalized runtime."""
        root=Path(directory)
        source=root/"observed.native.jsonl"
        source.write_text("".join(json.dumps(row)+"\n" for row in facts),encoding="utf-8")
        output=root/"observed-events.jsonl"
        ingest([source],output,run_start_epoch=origin)
        events=[json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
        if duplicate_receipt:
            duplicate=copy.deepcopy(events[-1]);duplicate["received_s"]+=.01
            events.append(duplicate)
        identities=[{"verified":True,"authority":"endpoint","namespace":"native-test",
                     "principal_id":"native-actor","selector":{"event_id":row["event_id"],"sensor_id":row["sensor_id"]},
                     "valid_from_epoch":origin,"valid_until_epoch":origin+10.} for row in facts]
        return build_windows(events,identity_enrichment=identities)

    def assert_prevector_refusal(self,windows,native,reason="native_admission",state=3):
        with patch("evaluator_runtime.vectorize_records") as vectorize:
            with self.assertRaisesRegex(ValueError,reason):
                evaluate_windows(windows,bundle([state]),enterprise_profile=profile(),native_evidence=native)
            vectorize.assert_not_called()

    def test_q3_requires_actual_linked_execution_not_endpoint_presence(self):
        events=q3_facts()
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,events)
            row=evaluate_windows([self.window(events)],bundle([3]),enterprise_profile=profile(),native_evidence=native)["results"][0]
            self.assertEqual(row["predicted_state"],3)
            self.assertEqual(len(row["native_outcomes"]["evidence_refs"]),2)
            self.assertEqual(row["state_estimate"]["evidence"]["native_outcomes"],row["native_outcomes"])
            events[1]["process_ref"]="unrelated-process"
            native,_=self.snapshot(directory,events)
            rejected=evaluate_windows([self.window(events)],bundle([3]),enterprise_profile=profile(),native_evidence=native)["results"][0]
            self.assertIsNone(rejected["predicted_state"])
            self.assertIn("missing_native_execution_context",rejected["applicability"]["reasons"])

    def test_q4_requires_cross_asset_connection_authentication_and_opened_session(self):
        events=q4_facts()
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,events)
            row=evaluate_windows([self.window(events)],bundle([4]),enterprise_profile=profile(),native_evidence=native)["results"][0]
            self.assertEqual(row["predicted_state"],4)
            self.assertEqual(len(row["native_outcomes"]["evidence_refs"]),3)
            events[1]["result"]="failure"
            native,_=self.snapshot(directory,events)
            row=evaluate_windows([self.window(events)],bundle([4]),enterprise_profile=profile(),native_evidence=native)["results"][0]
            self.assertIsNone(row["predicted_state"])
            self.assertFalse(row["unattributed_attack_candidate"])
            self.assertIn("missing_native_remote_authentication",row["applicability"]["reasons"])

    def test_outcomes_never_assign_or_override_model_state(self):
        events=q4_facts()
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,events)
            windows=self.pipeline(directory,events)
            admitted=evaluate_windows(copy.deepcopy(windows),bundle([4]),enterprise_profile=profile(),native_evidence=native)["results"][0]
            self.assertEqual(admitted["predicted_state"],4)
            row=evaluate_windows(copy.deepcopy(windows),bundle([1]),enterprise_profile=profile(),native_evidence=native)["results"][0]
            self.assertEqual(row["predicted_state"],1)
            self.assertFalse(row["native_outcomes"]["required"])

    def test_client_verified_flags_cannot_replace_enrolled_snapshot(self):
        events=q3_facts()
        row=self.window([])
        row["events"]=[{"event_id":"flow-a","source":"flow","operation":"connection","occurred_s":.1,"received_s":.2},
                       {"event_id":"app-a","source":"application","operation":"http_request","occurred_s":.1,"received_s":.2}]
        row["native_outcomes"]={"verified":True,"applicable":True}
        row["events"][0]["verified"]=True
        output=evaluate_windows([row],bundle([3]),enterprise_profile=profile())["results"][0]
        self.assertIsNone(output["predicted_state"])
        self.assertIn("missing_native_snapshot",output["applicability"]["reasons"])
        with self.assertRaisesRegex(ValueError,"snapshot loader"):
            evaluate_windows([self.window(events)],bundle([3]),enterprise_profile=profile(),native_evidence={"verified":True})

    def test_old_profiles_remain_unchanged_and_corporate_https_stage_abstains(self):
        events=[{"event_id":"http","source":"application","occurred_s":.1,"received_s":.2}]
        row=self.window([]);row["events"]=events
        self.assertEqual(evaluate_windows([copy.deepcopy(row)],bundle([4]),enterprise_profile={})["results"][0]["predicted_state"],4)
        rejected=evaluate_windows([row],bundle([4]),enterprise_profile=profile())["results"][0]
        self.assertIsNone(rejected["predicted_state"])
        self.assertIn("missing_native_outcome:q4",rejected["applicability"]["reasons"])

    def test_snapshot_refuses_tamper_labels_operator_channels_replays_and_conflicts(self):
        variants=[]
        event=q3_facts()[0]
        variants.append([{**event,"verified":True}])
        variants.append([{**event,"q_true":3}])
        variants.append([{**event,"execution_unit":"ssh.service"}])
        variants.append([event,copy.deepcopy(event)])
        remote=q4_facts()
        remote[1]["auth_session_id"]="conflicting-logon"
        variants.append(remote)
        for facts in variants:
            with self.subTest(facts=facts),tempfile.TemporaryDirectory() as directory,self.assertRaises(ValueError):
                self.snapshot(directory,facts)
        with tempfile.TemporaryDirectory() as directory:
            _,manifest=self.snapshot(directory,q3_facts())
            capture=Path(directory)/"dmz-native-endpoint.native.jsonl"
            capture.write_text(capture.read_text(encoding="utf-8")+"\n",encoding="utf-8")
            with self.assertRaisesRegex(ValueError,"checksum mismatch"):
                load_native_evidence(manifest,profile())

    def test_native_anchor_replay_staleness_and_event_mismatch_abstain(self):
        events=q3_facts()
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,events)
            rows=[self.window(events),self.window(events,index=1)]
            with self.assertRaisesRegex(ValueError,"replayed native observation before inference"):
                evaluate_windows(rows,bundle([3,3]),enterprise_profile=profile(),native_evidence=native)
            late=self.window(events)
            for event in late["events"]:event["received_s"]+=31.
            gate=assess_native_outcomes(late,3,profile(),native,set())
            self.assertIn("stale_native_outcome",gate["reasons"])
            wrong=self.window(events);wrong["events"][1]["result"]="failure"
            self.assertIn("native_outcome_event_mismatch",assess_native_outcomes(wrong,3,profile(),native,set())["reasons"])

    def test_full_pipeline_keeps_provenance_outside_features_and_rejects_management_reuse(self):
        facts=q3_facts()
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,facts)
            windows=self.pipeline(directory,facts)
            self.assertEqual(windows[0]["native_observations"][1],facts[1])
            self.assertNotIn("execution_unit",windows[0]["events"][0])
            output=evaluate_windows(windows,bundle([3]),enterprise_profile=profile(),native_evidence=native)["results"][0]
            self.assertEqual(output["predicted_state"],3)
            # Borrow IDs/time/session/action but retain actual management unit.
            modified=[{**row,"execution_unit":"ssh.service"} for row in facts]
            (Path(directory)/"observed-events.jsonl").unlink()
            windows=self.pipeline(directory,modified)
            self.assert_prevector_refusal(windows,native,"native_admission_unenrolled_execution_unit")

    def test_full_pipeline_rejects_24_hour_shift_with_matching_new_relative_origin(self):
        facts=q3_facts()
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,facts)
            shifted=[{**row,"occurred_epoch":row["occurred_epoch"]+86400.} for row in facts]
            windows=self.pipeline(directory,shifted,origin=ORIGIN+86400.)
            self.assertAlmostEqual(windows[0]["events"][0]["occurred_s"],.1,places=5)
            self.assert_prevector_refusal(windows,native,"native_admission_run_origin_mismatch")

    def test_full_pipeline_binds_all_native_attributes_not_only_action_projection(self):
        changes={"sensor_id":"another-sensor","asset_id":"INTERNAL","boot_id":"another-boot",
                 "execution_unit":"another-data.service","native_record_id":"another-native-record",
                 "process_ref":"another-process"}
        for key,value in changes.items():
            with self.subTest(field=key),tempfile.TemporaryDirectory() as directory:
                facts=q3_facts();native,_=self.snapshot(directory,facts)
                facts[-1][key]=value
                windows=self.pipeline(directory,facts)
                self.assert_prevector_refusal(windows,native)
        for key in ("connection_id","auth_session_id","source_asset_id"):
            with self.subTest(field=key),tempfile.TemporaryDirectory() as directory:
                facts=q4_facts();native,_=self.snapshot(directory,facts)
                facts[-1][key]="another-reference"
                windows=self.pipeline(directory,facts)
                self.assert_prevector_refusal(windows,native,state=4)

    def test_full_pipeline_unknown_management_beside_valid_proof_never_enters_features(self):
        valid=q3_facts()
        management=fact("management-new-id","discovery_action",time=.3,
                        native_record_id="management-new-native-id")
        management.update(sensor_id="management-operator-sensor",execution_unit="ssh.service")
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,valid)
            windows=self.pipeline(directory,valid+[management])
            self.assertEqual(len(windows[0]["events"]),3)
            self.assert_prevector_refusal(windows,native,"native_admission_unenrolled_sensor")

    def test_full_pipeline_unknown_native_only_q1_with_empty_snapshot_is_refused(self):
        management=[fact("management-a","execution_context"),fact("management-b","discovery_action",time=.2)]
        for event in management:event.update(sensor_id="management-operator-sensor",execution_unit="ssh.service")
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,[])
            windows=self.pipeline(directory,management)
            self.assert_prevector_refusal(windows,native,"native_admission_unenrolled_sensor",state=1)

    def test_admission_requires_pinned_capture_and_full_metadata_for_every_native_state(self):
        changes=[{"sensor_id":"out-of-scope-sensor"},{"asset_id":"GT-CONTROLLER"},
                 {"execution_unit":"ssh.service"},{"source":"auth"},
                 {"event_id":"unseen-event","native_record_id":"unseen-native-record"},
                 {"result":"failure"}]
        for change in changes:
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                facts=q3_facts();native,_=self.snapshot(directory,facts)
                observed=[{**facts[-1],**change}]
                windows=self.pipeline(directory,observed)
                self.assert_prevector_refusal(windows,native,state=1)
        with tempfile.TemporaryDirectory() as directory:
            facts=q3_facts();native,_=self.snapshot(directory,facts)
            windows=self.pipeline(directory,facts)
            self.assert_prevector_refusal(copy.deepcopy(windows),None,"native_admission_missing_snapshot",state=1)
            windows[0].pop("native_observations")
            self.assert_prevector_refusal(windows,native,"native_admission_missing_observation_metadata",state=1)
            for event in windows[0]["events"]:event["operation"]="endpoint_activity"
            self.assert_prevector_refusal(windows,native,"native_admission_missing_observation_metadata",state=1)

    def test_nonsensical_native_records_are_refused_before_any_model_features(self):
        for change in ({"source":"flow"},{"operation":"confirmed_attack"},
                       {"execution_unit":{"verified":True}},{"schema_version":True}):
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                native,_=self.snapshot(directory,q3_facts())
                observed=[{**q3_facts()[-1],**change}]
                with patch("evaluator_runtime.vectorize_records") as vectorize:
                    with self.assertRaises(ValueError):
                        windows=self.pipeline(directory,observed)
                        evaluate_windows(windows,bundle([1]),enterprise_profile=profile(),native_evidence=native)
                    vectorize.assert_not_called()

    def test_admission_keeps_non_native_http_flow_and_legacy_profiles(self):
        row=self.window([])
        row["events"]=[{"event_id":"http-a","source":"http","operation":"http_request","occurred_s":.1,"received_s":.2},
                       {"event_id":"flow-a","source":"flow","operation":"connection","occurred_s":.1,"received_s":.2}]
        output=evaluate_windows([row],bundle([1]),enterprise_profile=profile())
        self.assertEqual(output["results"][0]["predicted_state"],1)
        self.assertEqual(output["native_admission"]["admitted_native_observations"],0)
        legacy=self.window(q3_facts())
        legacy["native_observations"][-1]["execution_unit"]="ssh.service"
        output=evaluate_windows([legacy],bundle([1]),enterprise_profile={})
        self.assertEqual(output["results"][0]["predicted_state"],1)
        self.assertIsNone(output["native_admission"])

    def test_full_pipeline_rejects_same_native_id_with_altered_receipt_before_aggregation(self):
        facts=q3_facts()
        with tempfile.TemporaryDirectory() as directory:
            native,_=self.snapshot(directory,facts)
            with self.assertRaisesRegex(ValueError,"replayed native observation before aggregation"):
                self.pipeline(directory,facts,duplicate_receipt=True)
            (Path(directory)/"observed-events.jsonl").unlink()
            windows=self.pipeline(directory,facts)
            duplicate=copy.deepcopy(windows[0]["events"][-1]);duplicate["received_s"]+=.01
            windows[0]["events"].append(duplicate)
            with self.assertRaisesRegex(ValueError,"replayed or missing native event before inference"):
                evaluate_windows(windows,bundle([3]),enterprise_profile=profile(),native_evidence=native)
            windows[0]["events"].pop()
            second=copy.deepcopy(windows[0]);second["window_index"]=1;second.pop("native_observations")
            for event in second["events"]:event["received_s"]+=.01
            with self.assertRaisesRegex(ValueError,"replayed or missing native event before inference"):
                evaluate_windows(windows+[second],bundle([3,3]),enterprise_profile=profile(),native_evidence=native)

    def test_ingest_native_observations_and_iam_without_granting_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            native,manifest=self.snapshot(directory,q3_facts())
            path=Path(directory)/"dmz-native-endpoint.native.jsonl"
            self.assertEqual([row["operation"] for row in parse_native_outcomes(path)],["execution_context","discovery_action"])
            output=Path(directory)/"observations.jsonl"
            result=ingest([path],output,run_start_epoch=ORIGIN)
            self.assertEqual(result["records"],2)
            self.assertNotIn("evidence_ref",output.read_text(encoding="utf-8"))
            iam=Path(directory)/"iam-observations.jsonl"
            iam.write_text(json.dumps({"timestamp":ORIGIN,"sensor_id":"internal-api","request_id":"request-a",
                "session_id":"anonymous-session","principal_id":"attempted-alice","operation":"auth_attempt","result":"failure"})+"\n",encoding="utf-8")
            row=list(parse_iam_json(iam))[0]
            self.assertEqual(row["source"],"auth")
            self.assertEqual(row["object_id"],"attempted-alice")
            self.assertEqual(row["subject_id"],"unknown")
            self.assertEqual(row["source_context"],{})
            result=ingest([iam],Path(directory)/"iam-events.jsonl",run_start_epoch=ORIGIN)
            self.assertEqual(result["sources"],{"auth":1})

    def test_operator_and_ground_truth_streams_are_not_target_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            journal=root/"auth-journal.jsonl"
            event={"timestamp":ORIGIN,"_HOSTNAME":"INTERNAL",
                   "MESSAGE":"sshd: Failed password for alice from 10.10.10.10 port 42000 ssh2"}
            records=[{**event,"_SYSTEMD_UNIT":unit} for unit in
                     ("ssh.service","sshd.service","sudo.service","gt-controller.service","lab02-data-sshd.service")]
            journal.write_text("".join(json.dumps(row)+"\n" for row in records),encoding="utf-8")
            rows=list(parse_journald_json(journal))
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]["result"],"failure")
            unknown=root/"ground-truth.jsonl"
            unknown.write_text(json.dumps({"timestamp":ORIGIN,"ground_truth":True,"q_true":4})+"\n",encoding="utf-8")
            with self.assertRaisesRegex(ValueError,"explicit source format required"):
                ingest([unknown],root/"forbidden-events.jsonl")
            self.assertFalse((root/"forbidden-events.jsonl").exists())


if __name__=="__main__":unittest.main()
