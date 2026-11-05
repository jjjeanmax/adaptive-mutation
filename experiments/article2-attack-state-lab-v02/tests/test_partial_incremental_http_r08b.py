"""Signed software source fixtures, never actual measurement or quality tests."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB));sys.path.insert(0,str(LAB/'deployment/continuous-native-r08b'))
import partial_incremental_http_r08b as partial
import incremental_http_r08b as original
from enterprise_inputs_r08 import admit_inputs
spec=importlib.util.spec_from_file_location('partial_signed_incremental_fixture',LAB/'tests/test_incremental_http_r08b.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)


class PartialSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.IncrementalHTTPTests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixture.IncrementalHTTPTests.tearDownClass()
    def setUp(self):
        # A separately pinned synthetic source amendment, not an operational
        # measurement pin. The real source module keeps the fixed2142pin.
        self.amendment=fixture.encoded({'readonly_reader_source_sha256':original.v2.sha(original.reader_source()),
            'app_source_sha256':original.API_SOURCES,'source_kind':original.KIND})
        self.pin_patch=patch.object(partial,'AMENDMENT_SHA',original.v2.sha(self.amendment));self.pin_patch.start()
    def tearDown(self):self.pin_patch.stop()

    def inputs(self,root,*,unclocked=True,failure='operator_mechanical_OSError'):
        case=fixture.IncrementalHTTPTests(methodName='runTest');case.setUp()
        recorder=case.recorder(root/'raw');anonymous=case.api.request();login=case.api.login(cookie=anonymous['cookie'])
        recorder.record(case.reply(recorder),case.receipt(102.))
        if unclocked:case.api.tick=102.
        case.api.request('/api/items',cookie=login['cookie'])
        recorder.record(case.reply(recorder),case.receipt(104.));captured=recorder.close(transport_failure=failure)
        path=case.index(root,captured);index=json.loads(path.read_bytes())
        source_header=json.loads((root/'raw/manifest.json').read_bytes())
        receipts=[json.loads(line)for line in(root/'raw/receipts.jsonl').read_bytes().splitlines()]
        final={'status':'mechanical_failure_preserved','error_type':'OSError','kind':'actual_normal_control_source_acquisition_not_model_evaluation',
            'model_or_GT_used':False,'readiness_completed':True,'blocks_completed':8,'raw_capture':captured,'source_frames':1,
            'reference_clock_id':fixture.CLOCK,'run_start_epoch':90.,'actual_api_producer':case.api.meta}
        final_raw=fixture.encoded(final);(root/'final.json').write_bytes(final_raw)
        diagnosis={'kind':'read_only_normal_control_terminal_io_diagnosis_r08b','original_final_sha256':original.v2.sha(final_raw),
            'original_manifest_sha256':captured['sha256'],'original_failure':failure,'actual_durable_frames':2,
            'F_last_chunk_exists':False,'raw_bytes_or_receipts_modified':False,'model_or_truth_read':False,
            'last_complete_original_receipt':receipts[-1]['event']['receipt'],'last_C_chunk_sha256':receipts[-1]['event']['frame_sha256']}
        (root/'diagnosis.json').write_bytes(fixture.encoded(diagnosis))
        (root/'amendment.json').write_bytes(self.amendment)
        index.update(kind=partial.INDEX_KIND,reference_clock_id=fixture.CLOCK,
            terminal_controls={key:case.descriptor(root/name)for key,name in {'final':'final.json','diagnosis':'diagnosis.json','amendment':'amendment.json'}.items()})
        path=root/'partial-index.json';path.write_bytes(fixture.encoded(index))
        return case,captured,path

    def prepare(self,root,**kwargs):
        case,captured,path=self.inputs(root,**kwargs)
        result=partial.prepare(path,original.v2.sha(path.read_bytes()),root/'prepared')
        values=partial.load_prepared((root/'prepared').resolve(),result['manifest_sha256'],expected_inventory=result['payload_artifacts'])
        return case,captured,result,values

    def test_failed_parent_unchanged_and_old_loader_refuses_but_proven_positive_prefix_admits(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();case,captured,result,values=self.prepare(root)
            with self.assertRaisesRegex(ValueError,'refused incremental source suffix'):
                original.admit_stream(root/'raw',captured['sha256'])
            self.assertEqual(json.loads((root/'raw/manifest.json').read_bytes())['failure'],'operator_mechanical_OSError')
            self.assertEqual(original.v2.sha((root/'raw/manifest.json').read_bytes()),captured['sha256'])
            rows,profile,native,manifest,authorization=values
            batch=admit_inputs(rows,profile,authorization,native)
            self.assertEqual(sum(len(row['events'])for row in batch.records),3)
            proof=authorization.provenance['partial_acquisition']
            self.assertEqual(len(proof['unavailable_source_rows']),1)
            self.assertFalse(proof['unavailable_source_rows'][0]['feature_admitted'])
            self.assertEqual(proof['unavailable_source_rows'][0]['raw_first_receipt_epoch'],104.)
            self.assertTrue(all(p['raw_first_receipt_epoch']==102. for p in authorization.provenance['events'].values()))
            self.assertEqual(manifest['coverage_quality'],partial.COVERAGE)
            self.assertFalse(proof['full_nine_block_completion_claimed'])

    def test_no_clockless_tail_when_all_source_facts_have_actual_clock_scope(self):
        with tempfile.TemporaryDirectory()as directory:
            _,_,_,values=self.prepare(Path(directory).resolve(),unclocked=False)
            self.assertEqual(values[4].provenance['partial_acquisition']['unavailable_source_rows'],[])
            self.assertEqual(sum(len(r['events'])for r in values[0]),4)

    def test_unknown_terminal_failure_and_success_manifest_are_not_this_contract(self):
        for failure in('some_other_failure',None):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory()as directory:
                root=Path(directory).resolve();_,_,path=self.inputs(root,failure=failure)
                with self.assertRaises(ValueError):partial.prepare(path,original.v2.sha(path.read_bytes()),root/'prepared')
                self.assertFalse((root/'prepared').exists())

    def test_diagnosis_and_final_source_inventory_must_match_actual_immutable_parent(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();_,_,path=self.inputs(root)
            index=json.loads(path.read_bytes());diagnosis=json.loads((root/'diagnosis.json').read_bytes())
            diagnosis['last_complete_original_receipt']['reference_received_epoch']+=1
            (root/'diagnosis.json').write_bytes(fixture.encoded(diagnosis))
            index['terminal_controls']['diagnosis']['sha256']=original.v2.sha((root/'diagnosis.json').read_bytes())
            path.write_bytes(fixture.encoded(index))
            with self.assertRaisesRegex(ValueError,'actual last raw receipt'):
                partial.prepare(path,original.v2.sha(path.read_bytes()),root/'prepared')

    def test_resealed_derived_tail_inventory_tamper_still_fails_independent_replay(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();_,_,result,_=self.prepare(root)
            target=root/'prepared/unavailable-source-rows.jsonl';target.write_bytes(b'')
            manifest=json.loads((root/'prepared/manifest.json').read_bytes());manifest['files_sha256'][target.name]=original.v2.sha(b'')
            raw=fixture.encoded(manifest);(root/'prepared/manifest.json').write_bytes(raw)
            with self.assertRaisesRegex(ValueError,'independent source replay'):
                partial.load_prepared((root/'prepared').resolve(),original.v2.sha(raw))

    def test_memory_replay_matches_real_file_replay_with_all_original_receipts(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();_,captured,_=self.inputs(root)
            file_result=partial.admit_stream(root/'raw',captured['sha256'],captured['payload_artifacts'])
            payloads=dict(file_result[4]);before=dict(payloads)
            memory_result=partial.admit_payloads(payloads,captured['sha256'],captured['payload_artifacts'])
            self.assertEqual(fixture.encoded(file_result[:4]),fixture.encoded(memory_result[:4]))
            self.assertEqual(payloads,before)
            self.assertEqual(original.v2.sha(payloads['manifest.json']),captured['sha256'])

    def test_memory_replay_refuses_missing_extra_mutable_and_changed_original_frame(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();_,captured,_=self.inputs(root)
            payloads=partial.admit_stream(root/'raw',captured['sha256'])[4]
            variants=[]
            missing=dict(payloads);missing.pop('chunk-00001.json');variants.append(missing)
            extra=dict(payloads);extra['extra.json']=b'{}';variants.append(extra)
            mutable=dict(payloads);mutable['chunk-00001.json']=bytearray(mutable['chunk-00001.json']);variants.append(mutable)
            changed=dict(payloads);changed['chunk-00001.json']+=b' ';variants.append(changed)
            for value in variants:
                with self.subTest(keys=len(value)),self.assertRaises(ValueError):
                    partial.admit_payloads(value,captured['sha256'],captured['payload_artifacts'])

    def test_prepared_read_limits_follow_actual_size_including_empty_pending_inventory(self):
        import continuous_native_r08b as shared
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();_,_,result,_=self.prepare(root,unclocked=False)
            original_read=shared.read_file;seen=[]
            def checked(path,pin,limit):
                if Path(path).parent==root/'prepared'and Path(path).name!='manifest.json':
                    self.assertEqual(limit,min(partial.MAX_CAPTURE,Path(path).lstat().st_size))
                    seen.append((Path(path).name,limit))
                return original_read(path,pin,limit)
            with patch.object(shared,'read_file',side_effect=checked):
                partial.load_prepared((root/'prepared').resolve(),result['manifest_sha256'])
            self.assertIn(('unavailable-source-rows.jsonl',0),seen)

    def test_growth_after_size_snapshot_refuses_before_admission(self):
        import continuous_native_r08b as shared
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory).resolve();_,_,result,_=self.prepare(root)
            original_read=shared.read_file;changed=[]
            def grow_then_check(path,pin,limit):
                if Path(path)==root/'prepared/clock-0000-clock.json'and not changed:
                    self.assertEqual(limit,Path(path).lstat().st_size)
                    with Path(path).open('ab')as stream:stream.write(b' ')
                    changed.append(True)
                return original_read(path,pin,limit)
            with patch.object(shared,'read_file',side_effect=grow_then_check):
                with self.assertRaisesRegex(ValueError,'bounded continuous-native artifact'):
                    partial.load_prepared((root/'prepared').resolve(),result['manifest_sha256'])
            self.assertTrue(changed)


if __name__=='__main__':unittest.main()
