"""SOFTWARE protocol/proof fixtures; no SSH, Linux-root run or accuracy claim."""
import ast,copy,hashlib,importlib.util,json,pathlib,sys,tempfile,types,unittest
from unittest.mock import patch
LAB=pathlib.Path(__file__).resolve().parents[1];OP=LAB/'deployment/eve-ng-operator';sys.path[:0]=[str(OP),str(LAB/'tests')]
import native_persistent_root_transport_v4d as D
import native_persistent_root_transport_v4c as C
import test_native_persistent_root_transport_v4c as fixture

facade=types.SimpleNamespace(**vars(D._module));facade.PersistentNativeRootV4c=D.PersistentNativeRootV4d
class FailureConnection(fixture.Connection):
    def __init__(self,*,exit_ready=True):super().__init__();self._ready=exit_ready;self.error_bytes=bytearray(b'PRIVATE_STDERR_SHOULD_NEVER_BE_EXPORTED')
    def write(self,text):
        v=json.loads(text)
        if v['kind']=='native_root_worker_query_v4c':
            self.sent.append(v);self.output.extend(D.canonical({'schema_version':4,'kind':'native_root_worker_failed_v4d','worker':self.worker,'last_query_id':v['query_id'],'error_type':'ValueError','no_automatic_retry':True,'constant_error':'native V3 audit must be active and lossless'})+b'\n');self.eof=True
        else:super().write(text)
    def exit_status_ready(self):return self.eof and self._ready
    def recv_ready(self):return bool(self.output)
    def recv_stderr_ready(self):return bool(self.error_bytes)
    def recv_stderr(self,size):raw=bytes(self.error_bytes[:size]);del self.error_bytes[:size];return raw
    def recv_exit_status(self):self.exit_status_calls+=1;return 21

class DiagnosticsTests(unittest.TestCase):
    def test_frozen_reader_and_positive_success_path_primitives_unchanged(self):
        def node(source,name):return ast.dump(next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)and n.name==name),include_attributes=False)
        self.assertEqual(node(C.WORKER_SOURCE,'frozen_snapshot_body'),node(D.WORKER_SOURCE,'frozen_snapshot_body'))
        self.assertEqual(C.SOURCE_PINS,D.SOURCE_PINS);self.assertNotEqual(C.WORKER_SHA256,D.WORKER_SHA256)
        self.assertEqual(hashlib.sha256((OP/'native_persistent_root_transport_v4c.py').read_bytes()).hexdigest(),D.BASE_SHA)
        self.assertIn('self.sequence < MAX_QUERIES',D._text);self.assertEqual(D._module.MAX_REPLY,24*1024**2);self.assertEqual(D._module.WORKER_TIMEOUT_SECONDS,90)

    def test_actual_worker_handler_emits_only_whitelisted_constant_before_exit21(self):
        handler=next(n for n in ast.parse(D.WORKER_SOURCE).body if isinstance(n,ast.Try)).handlers[0]
        for error,expected in [(ValueError('native V3 audit must be active and lossless'),'native V3 audit must be active and lossless'),(ValueError('PRIVATE_SECRET_NOT_ALLOWED'),'not_whitelisted_detail_withheld'),(RuntimeError('PRIVATE_SECRET_NOT_ALLOWED'),'not_whitelisted_detail_withheld')]:
            outputs=[];scope={'error':error,'FROZEN_VALUE_ERROR_CONSTANTS':D.VALUE_ERROR_CONSTANTS,'emit':outputs.append,'worker':{'SOFTWARE':True},'previous':2}
            with self.assertRaises(SystemExit)as raised:exec(compile(ast.Module(body=handler.body,type_ignores=[]),'<exact_new_worker_error_handler>','exec'),scope)
            self.assertEqual(raised.exception.code,21);self.assertEqual(outputs[0]['constant_error'],expected);self.assertNotIn('PRIVATE_SECRET',json.dumps(outputs))

    def test_genuine_original_V3_positive_series_factory_with_explicit_new_TCB_fixture(self):
        # The original proof factory remains genuine; only this SOFTWARE
        # fixture's transport binding is explicitly the new class/worker SHA.
        test=fixture.PersistentNativeUnchangedAdmissionTests('test_original_signed_native_bytes_and_first_receipts_feed_unchanged_genuine_series')
        with patch.object(fixture,'transport',facade):
            result=unittest.TestResult();unittest.TestSuite([test]).run(result)
        self.assertEqual(result.errors,[]);self.assertEqual(result.failures,[]);self.assertEqual(result.testsRun,1)

    def test_old_v4c_process_identity_guard_rejects_new_worker_hash(self):
        class NewHashConnection(fixture.Connection):
            def exec_command(self,command,**kwargs):
                r=super().exec_command(command,**kwargs);v=json.loads(self.output);v['worker']['worker_source_sha256']=D.WORKER_SHA256;self.output[:]=C.canonical(v)+b'\n';return r
        with tempfile.TemporaryDirectory()as temp,patch.object(fixture,'transport',C):
            with self.assertRaisesRegex(ValueError,'process_identity'):
                C.PersistentNativeRootV4c(NewHashConnection(),'INTERNAL',fixture.BOOT,pathlib.Path(temp)/'worker','SOFTWARE',expected_host_key_fingerprint=fixture.HOST_PIN,wall_ns=lambda:100000000000,perf_ns=lambda:100000000000)

    def run_failure(self,root,connection):
        w=D.PersistentNativeRootV4d(connection,'INTERNAL',fixture.BOOT,root/'worker','SOFTWARE',expected_host_key_fingerprint=fixture.HOST_PIN,wall_ns=lambda:100000000000,perf_ns=lambda:100000000000)
        q={'asset_id':'INTERNAL','boot_id':fixture.BOOT,'source_sha256':D.SOURCE_PINS};poll=root/'poll';poll.mkdir()
        with self.assertRaisesRegex(ValueError,'unchanged_native_root_snapshot_failed'):w.collect(q,output_directory=poll)
        frame=json.loads((w.directory/'worker-failure-control.json').read_bytes());self.assertEqual(frame['constant_error'],'native V3 audit must be active and lossless')
        return w

    def test_exit21_durable_counts_before_reject_never_source_success(self):
        with tempfile.TemporaryDirectory()as temp,patch.object(fixture,'transport',facade):
            root=pathlib.Path(temp);c=FailureConnection();w=self.run_failure(root,c)
            with self.assertRaisesRegex(ValueError,'closed_unsuccessful'):w.close()
            value=json.loads((w.directory/'worker-exit.json').read_bytes());self.assertTrue(value['actual_SSH_exit_verified']);self.assertEqual(value['actual_SSH_exit_code'],21);self.assertEqual(value['state'],'closed_unsuccessful');self.assertFalse(value['source_success_or_admission']);self.assertEqual(c.exit_status_calls,1);self.assertEqual(value['stderr_bytes'],len(b'PRIVATE_STDERR_SHOULD_NEVER_BE_EXPORTED'))
            self.assertFalse((w.directory/'worker-close-stderr.raw').exists());self.assertNotIn('PRIVATE_STDERR',b''.join(p.read_bytes()for p in root.rglob('*')if p.is_file()).decode())

    def test_unknown_exit_is_not_fabricated_and_observed_only_once(self):
        with tempfile.TemporaryDirectory()as temp,patch.object(fixture,'transport',facade):
            root=pathlib.Path(temp);c=FailureConnection(exit_ready=False);w=self.run_failure(root,c)
            with patch.object(D.time,'monotonic',side_effect=[0,6]):
                with self.assertRaisesRegex(ValueError,'separate_pinned_postflight'):w.close()
            value=json.loads((w.directory/'worker-failed-exit-observation.json').read_bytes());self.assertFalse(value['actual_SSH_exit_verified']);self.assertIsNone(value['actual_SSH_exit_code']);self.assertEqual(value['state'],'ownership_unresolved');self.assertFalse((w.directory/'worker-exit.json').exists());self.assertEqual(c.exit_status_calls,0)

    def test_closed_channel_without_SSH_exit_status_is_still_unknown(self):
        class NoExitStatus(FailureConnection):
            def recv_exit_status(self):self.exit_status_calls+=1;return -1
        with tempfile.TemporaryDirectory()as temp,patch.object(fixture,'transport',facade):
            root=pathlib.Path(temp);c=NoExitStatus();w=self.run_failure(root,c)
            with self.assertRaisesRegex(ValueError,'separate_pinned_postflight'):w.close()
            value=json.loads((w.directory/'worker-failed-exit-observation.json').read_bytes());self.assertFalse(value['actual_SSH_exit_verified']);self.assertIsNone(value['actual_SSH_exit_code']);self.assertEqual(value['observed_SSH_exit_status'],-1);self.assertFalse((w.directory/'worker-exit.json').exists())

    def test_normal_close_nonzero_receipt_is_retained_without_second_status_or_write(self):
        class Exit21AfterNormalFrame(fixture.Connection):
            def recv_exit_status(self):self.exit_status_calls+=1;return 21
        with tempfile.TemporaryDirectory()as temp,patch.object(fixture,'transport',facade):
            c=Exit21AfterNormalFrame();root=pathlib.Path(temp);w=D.PersistentNativeRootV4d(c,'INTERNAL',fixture.BOOT,root/'worker','SOFTWARE',expected_host_key_fingerprint=fixture.HOST_PIN,wall_ns=lambda:100000000000,perf_ns=lambda:100000000000)
            with self.assertRaisesRegex(ValueError,'actual_native_worker_exit_not_clean'):w.close()
            original=json.loads((w.directory/'worker-exit.json').read_bytes());new=json.loads((w.directory/'worker-failed-exit-observation.json').read_bytes());self.assertEqual(original['kind'],'actual_persistent_root_SSH_worker_exit_v4c');self.assertEqual(original['actual_SSH_exit_code'],21);self.assertTrue(new['actual_SSH_exit_verified']);self.assertEqual(new['state'],'closed_unsuccessful');self.assertFalse(new['source_success_or_admission']);self.assertEqual(c.exit_status_calls,1)

if __name__=='__main__':unittest.main(verbosity=2)
