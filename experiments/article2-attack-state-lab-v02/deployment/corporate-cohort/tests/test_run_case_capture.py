"""Case-driver ordering/refusal fixtures; no SSH, console, capture or traffic."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

HERE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("case_capture_glue_fixture",HERE/"run_case_capture.py")
driver=importlib.util.module_from_spec(spec);spec.loader.exec_module(driver)


class CaseCaptureDriverTests(unittest.TestCase):
    def test_error_receipts_expose_only_bounded_refusal_identifiers(self):
        Refused=type("Refused",(Exception,),{})
        self.assertEqual(driver.safe_refusal_code(Refused("cohort_unexpected_operation_result")),"cohort_unexpected_operation_result")
        for error in(ValueError("ordinary_error"),Refused("password=secret"),Refused("multi\nline"),Refused("a"*97),Refused("first","second")):
            self.assertIsNone(driver.safe_refusal_code(error))

    def fixture(self,root,*,channel="http",action="normal",success=True):
        self.events=[];self.full={"node":6,"pid":1,"start_ticks":2,"expected_mac":"fixed","serial":{"port":3},"runtime":"full/runtime","netns":"net:[4]","hostname":"USERS-QA"}
        def switch(*args,**kw):self.events.append("switch");return {"success":success}
        def collect(args):
            self.events.append("capture-"+args.output.name.rsplit("-",1)[-1]);args.output.mkdir()
            raw=json.dumps({"reference_received_epoch":99.}).encode();(args.output/"manifest.json").write_bytes(raw)
            return hashlib.sha256(raw).hexdigest()
        def client(args,principal,chosen,pin,*,on_ready,expected_process):
            self.events.append("http-start");self.assertEqual(expected_process,self.full)
            if on_ready:
                result=on_ready({"status":"authenticated_phase_ready"});self.assertEqual(result["reference_received_epoch"],99.)
                self.events.append("same-session-continue")
            self.events.append("http-finish");return {"native_evidence":False}
        def native(*args,**kw):
            self.events.append("native-one-action");self.assertEqual(args[2],action);self.assertEqual(kw["expected_process"],self.full)
            return {"native_evidence":False}
        def native_capture(callback,**kw):
            self.events.append("native-capture-ready");callback();self.events.append("native-capture-complete")
            path=root/"native-receipt.json";path.write_text(json.dumps({"status":"actual_raw_capture_complete","callback_completed":True,"raw_root":str(root/"native-raw"),"targets":{}}));return path
        deps=SimpleNamespace(ssh=SimpleNamespace(EVE_PINS="eve",GUEST_PINS="guests",KEY="key"),policy=SimpleNamespace(switch_case=Mock(side_effect=switch)),
            api_capture=SimpleNamespace(_wall_ns=lambda:100_000_000_000,collect=Mock(side_effect=collect)),
            native_capture=SimpleNamespace(run=Mock(side_effect=native_capture)),native=SimpleNamespace(run_case=Mock(side_effect=native)),
            client=SimpleNamespace(run_case=Mock(side_effect=client)))
        plan={"channel":channel,"scheduled_start_epoch":90.,"scheduled_end_epoch":110.,"actual_principal_to_authenticate":"qa_tr"}
        publication={"start_epoch":90.,"issuer_id":"issuer","authorization_issuer_public_key_sha256":"a"*64}
        material={name:b"fixture"for name in("registry","issuer_public","qa_certificate","service_certificate","service_private_key")}
        value={"publication_manifest_sha256":"b"*64,"case_plan_sha256":"c"*64}
        stage=root/"stage.json";stage.write_text("fixture")
        return deps,plan,publication,material,value,stage

    def run_fixture(self,root,*,channel="http",action="normal",success=True):
        deps,plan,pub,material,value,stage=self.fixture(root,channel=channel,action=action,success=success)
        with patch.object(driver,"_dependencies",return_value=deps),patch.object(driver,"_load_case",return_value=value),\
            patch.object(driver,"validate_case",return_value=(plan,pub,material,action)),\
            patch.object(driver,"fresh_process",return_value=(self.full,{"source_sha256":"d"*64},{"fixture":True})),\
            patch.object(driver,"discover_producer",return_value={"producer_id":"opaque"}),\
            patch.object(driver,"RAW_BASE",root),patch.object(driver,"CONTROL_BASE",root),patch.object(driver,"NATIVE_STAGE",stage),\
            patch.object(driver.time,"sleep",side_effect=lambda _:self.events.append("real-wait")),\
            patch.object(driver.time,"perf_counter_ns",side_effect=[0,1_100_000_000,1_100_000_001]):
            if not success:
                with self.assertRaisesRegex(ValueError,"refused"):driver.run("/root/lab02-cohort-schedule-20261104T194101Z","tr-01")
                self.assertFalse(deps.client.run_case.called);self.assertFalse(deps.native.run_case.called);self.assertFalse(deps.api_capture.collect.called)
                return deps,None
            return deps,driver.run("/root/lab02-cohort-schedule-20261104T194101Z","tr-01")

    def test_policy_failure_blocks_all_stimulus_and_preserves_failure_receipt(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);self.run_fixture(root,success=False)
            receipt=json.loads(next(root.glob("cohort-*/receipt.json")).read_bytes())
            self.assertEqual(receipt["status"],"failed_or_refused_preserved");self.assertEqual(receipt["failed_phase"],"switch_signed_case_policy")

    def test_normal_collects_once_after_client_finishes_and_initial_stop_defaults_false(self):
        with tempfile.TemporaryDirectory()as directory:
            deps,result=self.run_fixture(Path(directory))
            self.assertEqual(self.events,["switch","http-start","http-finish","capture-final"])
            self.assertFalse(deps.policy.switch_case.call_args.kwargs["initial_api_v1_stop"])
            self.assertEqual(len(result["captures"]),1)

    def test_probe_waits_after_actual_warmup_capture_before_same_session_continuation(self):
        with tempfile.TemporaryDirectory()as directory:
            _,result=self.run_fixture(Path(directory),action="route_probe")
            self.assertEqual(self.events,["switch","http-start","capture-warmup","real-wait","same-session-continue","http-finish","capture-final"])
            self.assertEqual([x["phase"]for x in result["captures"]],["warmup","final"])

    def test_native_passes_one_closed_callback_and_full_qemu_identity(self):
        with tempfile.TemporaryDirectory()as directory:
            deps,result=self.run_fixture(Path(directory),channel="native",action="remote_inventory")
            self.assertEqual(self.events,["switch","native-capture-ready","native-one-action","native-capture-complete"])
            self.assertEqual(deps.native.run_case.call_count,1);self.assertFalse(deps.client.run_case.called)
            self.assertEqual(result["captures"][0]["channel"],"native")

    def test_paths_and_actions_cannot_expand_the_fixed_case_scope(self):
        root="/root/lab02-cohort-schedule-20261104T194101Z"
        self.assertEqual(driver.publication_path(root+"/operator-cases/tr-01.json","tr-01"),root)
        for path,case in((root,"tr-00"),(root,"te-14"),(root+"/../else","tr-01"),(root+"/operator-cases/tr-02.json","tr-01")):
            with self.subTest(path=path,case=case),self.assertRaises(ValueError):driver.publication_path(path,case)
        with self.assertRaisesRegex(ValueError,"one reviewed"):
            driver.validate_case({"case_plan":{"case_id":"tr-05","native_actions":["arbitrary"]},"publication":{}},"tr-05")

    def test_campaign_global_window_preserves_all39_ordered_cases_without_slot_retiming(self):
        publication={"status":"new_future_registry_campaign_published_not_activated","schedule_mode":"ordered_cases_shared_authorization_window",
            "start_epoch":1000.,"end_epoch":4600.,"case_order":list(driver.CASE_ORDER)}
        self.assertEqual(len(publication["case_order"]),39)
        for case in driver.CASE_ORDER:self.assertEqual(driver.publication_interval(publication,case),(1000.,4600.))
        root="/root/lab02-cohort-campaign-20261104T201000Z"
        self.assertEqual(driver.publication_path(root,"te-13"),root)
        self.assertEqual(driver.publication_path(root+"/operator-cases/va-07.json","va-07"),root)
        historical={"status":"new_future_registry_schedule_published_not_activated","start_epoch":1000.,"case_seconds":60}
        self.assertEqual(driver.publication_interval(historical,"tr-02"),(1060.,1120.))

    def test_campaign_rejects_duplicate_reordered_missing_cases_and_stretched_window(self):
        publication={"status":"new_future_registry_campaign_published_not_activated","schedule_mode":"ordered_cases_shared_authorization_window",
            "start_epoch":1000.,"end_epoch":4600.,"case_order":list(driver.CASE_ORDER)}
        mutations=[{"case_order":driver.CASE_ORDER[:-1]}, {"case_order":[driver.CASE_ORDER[0]]*39},
            {"case_order":list(reversed(driver.CASE_ORDER))}, {"end_epoch":4601.}, {"end_epoch":float("nan")},
            {"schedule_mode":"arbitrary"}, {"status":"already_used_campaign"}]
        for changed in mutations:
            with self.subTest(changed=changed),self.assertRaises(ValueError):driver.publication_interval({**publication,**changed},"tr-01")

    def test_fresh_process_preserves_full_identity_and_rejects_any_public_pin_change(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);deps,_,_,_,_,_=self.fixture(root)
            public={key:self.full[key]for key in driver.QEMU_FIELDS}
            receipt={"qemu_process_pin":public,"staging":{}}
            path=root/"receipt.json";path.write_text(json.dumps(receipt))
            ssh=Mock();deps.client.connect=Mock(return_value=ssh);deps.client.inventory=Mock(return_value=[self.full]);deps.client.select_process=Mock(return_value=self.full)
            with patch.object(driver,"HTTP_STAGE",path),patch.object(driver,"CLIENT_STAGE",path):
                selected,_,_=driver.fresh_process(deps,SimpleNamespace())
                self.assertEqual(selected,self.full);self.assertIn("netns",selected)
                changed={**self.full,"start_ticks":999};deps.client.select_process.return_value=changed
                with self.assertRaisesRegex(ValueError,"full QEMU"):driver.fresh_process(deps,SimpleNamespace())


if __name__=="__main__":unittest.main()
