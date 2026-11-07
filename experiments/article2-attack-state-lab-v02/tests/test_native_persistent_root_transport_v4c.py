"""Offline framing/TCB fixtures, not Linux-root measurements or real captures."""
import ast
import base64
import copy
import hashlib
import io
import importlib.util
import json
from pathlib import Path
import shlex
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import native_persistent_root_transport_v4c as transport

BOOT='c55118c7-aa80-47cf-80e5-dc0432f5f1b0'
KEY=b'constructed-pinned-host-key'
HOST_PIN='SHA256:'+base64.b64encode(hashlib.sha256(KEY).digest()).decode().rstrip('=')


class Connection:
    def __init__(self, *, body=b'{"constructed":"source bytes"}\n', fragment=None, mode=None, epoch=100.):
        self.body,self.fragment,self.mode,self.epoch=body,fragment,mode,epoch
        self.sent=[];self.commands=[];self.output=bytearray();self.channel=self
        self.stderr=io.BytesIO();self.eof=False;self.closed=False;self.read_error=False
        self.exit_status_calls=0;self.gate=None
        self.on_query_written=None
    def get_transport(self):return self
    def is_active(self):return True
    def is_authenticated(self):return True
    def get_remote_server_key(self):return self
    def asbytes(self):return KEY
    def exec_command(self,command,**kwargs):
        self.commands.append(command)
        if transport.WORKER_EXIT_PROBE in shlex.split(command):
            self.probe=True;self.output.clear();self.eof=False;self.read_error=False
            return self,self,self.stderr
        self.probe=False;args=shlex.split(command);nonce,asset,boot=args[-3:]
        worker_argv=args[args.index('/usr/bin/python3'):]
        self.worker={'worker_nonce':nonce,'asset_id':asset,'boot_id':boot,'pid':700,'start_ticks':900,
            'uid':0,'worker_source_sha256':transport.WORKER_SHA256,
            'worker_argv_sha256':transport.sha(b'\0'.join(v.encode()for v in worker_argv)+b'\0')}
        ready={'schema_version':4,'kind':'native_persistent_root_worker_ready_v4c','worker':self.worker,
            'source_sha256':transport.SOURCE_PINS,'max_queries':32,'external_timeout_seconds':90,
            'snapshot_validation_cache':False,'per_query_success_is_SSH_exit':False}
        if self.mode=='wrong_ready_boot':ready['worker']=dict(self.worker,boot_id=str(uuid.uuid4()))
        self.output.extend(transport.canonical(ready)+b'\n')
        return self,self,self.stderr
    def write(self,text):
        value=json.loads(text);self.sent.append(value)
        if self.probe:
            state='owned_worker_still_running' if self.mode=='exit_probe_live' else 'original_worker_exited_PID_absent'
            reply={'kind':'native_persistent_root_worker_exit_probe_v4c','boot_id':self.worker['boot_id'],
                'worker':self.worker,'observed_start_ticks':900 if self.mode=='exit_probe_live' else None,
                'state':state,'actual_original_worker_exit_verified':self.mode!='exit_probe_live',
                'no_signal_or_source_actions':True}
            self.output.extend(transport.canonical(reply)+b'\n');self.eof=True;return
        if value['kind']=='native_root_worker_stop_v4c':
            self.output.extend(transport.canonical({'schema_version':4,'kind':'wrong_close_frame' if self.mode=='wrong_close' else 'native_root_worker_closed_v4c',
                'worker':self.worker,'completed_queries':value['last_query_id']})+b'\n');self.eof=True;return
        if self.gate is not None:self.gate[0].set();self.gate[1].wait(3)
        if self.on_query_written is not None:self.on_query_written()
        qid=value['query_id'];query_sha=transport.sha(transport.canonical(value['query']))
        if self.mode=='reader_failure':
            self.output.extend(transport.canonical({'schema_version':4,'kind':'native_root_worker_failed_v4c',
                'worker':self.worker,'last_query_id':qid,'error_type':'ValueError','no_automatic_retry':True})+b'\n');self.eof=True;return
        header={'schema_version':4,'kind':'native_root_worker_payload_header_v4c','worker':self.worker,
            'query_id':qid,'query_sha256':query_sha,'capture_bytes':len(self.body),'capture_sha256':transport.sha(self.body),
            'snapshot_started_epoch':self.epoch,'snapshot_finished_epoch':self.epoch+.01,'snapshot_duration_ns':10000000}
        footer={'schema_version':4,'kind':'native_root_worker_query_outcome_v4c','worker':self.worker,
            'query_id':qid,'query_sha256':query_sha,'capture_sha256':transport.sha(self.body),
            'reader_returned_normally':True,'per_query_success_is_SSH_exit':False,'payload_written_epoch':self.epoch+.02}
        if self.mode=='wrong_id':header['query_id']=qid-1
        if self.mode=='wrong_nonce':header['worker']=dict(self.worker,worker_nonce=str(uuid.uuid4()))
        if self.mode=='oversized':header['capture_bytes']=transport.MAX_REPLY+1
        if self.mode=='partial_header':self.output.extend(b'{"schema_version":');self.eof=True;return
        self.output.extend(transport.canonical(header)+b'\n')
        if self.mode in('partial_body','timeout_body'):
            self.output.extend(self.body[:4]);self.eof=self.mode=='partial_body';self.read_error=self.mode=='timeout_body';return
        self.output.extend(self.body)
        if self.mode=='wrong_footer':footer['kind']='invented_standalone_exit0'
        self.output.extend(transport.canonical(footer)+b'\n')
        if self.mode=='trailing':self.output.extend(b'unrequested-extra-frame\n')
    def flush(self):pass
    def shutdown_write(self):self.stdin_closed=True
    def recv(self,size):
        if not self.output:
            if self.read_error:raise TimeoutError('constructed timeout')
            return b''
        n=min(size,len(self.output),self.fragment or size)
        raw=bytes(self.output[:n]);del self.output[:n];return raw
    def recv_exit_status(self):self.exit_status_calls+=1;return 0
    def close(self):self.closed=True


class PersistentNativeRootV4cTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.value=100_000_000_000
    def query(self):
        return {'asset_id':'INTERNAL','boot_id':BOOT,'producer_id':'6a1ea472-088f-4932-a090-9ca0454bc56b',
            'context_enrollment_raw_sha256':'b'*64,'source_sha256':transport.SOURCE_PINS,
            'audit_device':8,'audit_inode':900,'audit_start_offset':500,'source_start_epoch':99.,
            'python_executable_sha256':'c'*64}
    def worker(self,connection,folder='worker',**kwargs):
        return transport.PersistentNativeRootV4c(connection,'INTERNAL',BOOT,self.root/folder,'fixture-clock',
            expected_host_key_fingerprint=HOST_PIN,wall_ns=lambda:self.value,perf_ns=lambda:self.value,**kwargs)
    def poll(self,worker,name):
        path=self.root/name;path.mkdir();return worker.collect(self.query(),output_directory=path)

    def test_two_fragmented_or_coalesced_queries_share_one_real_worker_and_exit_only_at_close(self):
        for fragment in(None,1,7):
            with self.subTest(fragment=fragment):
                c=Connection(fragment=fragment);w=self.worker(c,folder='worker-'+str(fragment))
                first=self.poll(w,'poll-a-'+str(fragment));second=self.poll(w,'poll-b-'+str(fragment))
                self.assertEqual(first[0],c.body);self.assertEqual(second[0],c.body)
                self.assertEqual(len(c.commands),1);self.assertEqual(c.exit_status_calls,0)
                self.assertIn('/usr/bin/timeout --signal=TERM --kill-after=2 90s',c.commands[0])
                self.assertEqual([p['query_id']for p in c.sent],[1,2])
                self.assertEqual(json.loads(first[1])['kind'],'root_native_delegated_positive_first_acquisition_v3a')
                w.close();self.assertEqual(c.exit_status_calls,1)
                final=json.loads((w.directory/'worker-exit.json').read_bytes())
                self.assertEqual(final['actual_SSH_exit_code'],0)

    def test_receipt_and_original_payload_are_durable_before_footer_semantic_parse(self):
        c=Connection();w=self.worker(c);folder=self.root/'poll';folder.mkdir()
        original=transport.PersistentNativeRootV4c._parse_line
        def checked(raw):
            value=original(raw)
            if value.get('kind')=='native_root_worker_query_outcome_v4c':
                self.assertEqual((folder/'capture.json').read_bytes(),c.body)
                receipt=json.loads((folder/'receipt.json').read_bytes())
                self.assertEqual(receipt['sha256'],transport.sha(c.body))
            return value
        with patch.object(transport.PersistentNativeRootV4c,'_parse_line',staticmethod(checked)):
            w.collect(self.query(),output_directory=folder)
        w.close()

    def test_coalesced_capture_first_receipt_is_not_retimed_by_header_fsync(self):
        c=Connection();w=self.worker(c);original=transport.durable_write
        def slow_header(path,raw):
            value=original(path,raw)
            if Path(path).name=='worker-header.raw':self.value+=100_000_000
            return value
        with patch.object(transport,'durable_write',slow_header):
            _,receipt=self.poll(w,'poll')
        self.assertEqual(json.loads(receipt)['reference_received_epoch'],100.)
        self.assertEqual(json.loads(receipt)['qpc_duration_ns'],0)
        self.assertEqual(self.value,100_100_000_000)
        w.close()

    def test_replayed_query_wrong_nonce_oversize_or_footer_trailing_bytes_poison_without_retry(self):
        for mode in('wrong_id','wrong_nonce','oversized','wrong_footer','trailing','partial_header','reader_failure'):
            with self.subTest(mode=mode):
                c=Connection(mode=mode);w=self.worker(c,folder='worker-'+mode)
                with self.assertRaises(ValueError):self.poll(w,'poll-'+mode)
                self.assertTrue(w.failed);self.assertEqual(len(c.commands),1)
                with self.assertRaisesRegex(ValueError,'unfailed'):self.poll(w,'retry-'+mode)
                with self.assertRaisesRegex(ValueError,'exit_requires_separate'):w.close()
                self.assertEqual(c.exit_status_calls,0)

    def test_partial_EOF_and_timeout_preserve_actual_prefix_and_receipt(self):
        for mode in('partial_body','timeout_body'):
            with self.subTest(mode=mode):
                c=Connection(mode=mode);w=self.worker(c,folder='worker-'+mode)
                with self.assertRaisesRegex(ValueError,'partial_payload'):self.poll(w,'poll-'+mode)
                folder=self.root/('poll-'+mode)
                self.assertEqual((folder/'capture.json').read_bytes(),c.body[:4])
                self.assertEqual(json.loads((folder/'receipt.json').read_bytes())['bytes'],4)
                self.assertFalse((folder/'worker-query-outcome.json').exists())
                with self.assertRaises(ValueError):w.close()

    def test_wrong_worker_boot_rejects_before_query_and_does_not_reconnect(self):
        c=Connection(mode='wrong_ready_boot')
        with self.assertRaisesRegex(ValueError,'worker_process_identity'):self.worker(c)
        self.assertEqual(c.sent,[]);self.assertEqual(len(c.commands),1);self.assertTrue(c.closed)

    def test_receipt_fsync_failure_retains_capture_and_never_parses_success_footer(self):
        c=Connection();w=self.worker(c);original=transport.durable_write
        def fail_receipt(path,raw):
            if Path(path).name=='receipt.json':raise OSError('constructed fsync failure')
            return original(path,raw)
        with patch.object(transport,'durable_write',fail_receipt):
            with self.assertRaises(OSError):self.poll(w,'poll')
        self.assertEqual((self.root/'poll/capture.json').read_bytes(),c.body)
        self.assertFalse((self.root/'poll/worker-query-outcome.json').exists())
        with self.assertRaises(ValueError):w.close()

    def test_frozen_worker_calls_unchanged_snapshot_each_query_and_propagates_second_integrity_failure(self):
        tree=ast.parse(transport.WORKER_SOURCE)
        node=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='frozen_snapshot_body')
        calls=[]
        def snapshot(q):
            calls.append(copy.deepcopy(q))
            if len(calls)==2:raise ValueError('constructed_ELF_or_source_integrity_change')
            return {'actual_snapshot_call':len(calls)}
        import time
        ns={'capture':SimpleNamespace(root_snapshot=snapshot),'json':json,'time':time,
            'need':lambda ok,reason:transport.require(ok,reason)}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<offline-exact-worker-snapshot-function>','exec'),ns)
        body,*_=ns['frozen_snapshot_body'](self.query())
        self.assertEqual(body,b'{"actual_snapshot_call":1}\n')
        with self.assertRaisesRegex(ValueError,'integrity_change'):ns['frozen_snapshot_body'](self.query())
        self.assertEqual(len(calls),2)
        capture,_=transport.native_providers()
        self.assertEqual(capture.source_pins(),transport.SOURCE_PINS)

    def test_concurrent_query_attempt_never_sends_second_packet_or_promotes_first_after_HOLD(self):
        c=Connection();entered,release=threading.Event(),threading.Event();c.gate=(entered,release);w=self.worker(c)
        errors=[]
        def first():
            try:self.poll(w,'first')
            except BaseException as error:errors.append(error)
        thread=threading.Thread(target=first);thread.start();self.assertTrue(entered.wait(2))
        with self.assertRaisesRegex(ValueError,'one_outstanding'):self.poll(w,'second')
        release.set();thread.join(3);self.assertFalse(thread.is_alive())
        self.assertEqual(len(c.sent),1);self.assertTrue(errors)
        self.assertEqual((self.root/'first/capture.json').read_bytes(),c.body)
        self.assertFalse((self.root/'first/worker-query-outcome.json').exists())
        with self.assertRaises(ValueError):w.close()

    def test_failed_worker_can_rotate_only_after_one_separate_pinned_actual_exit_probe(self):
        for live in (False,True):
            with self.subTest(live=live):
                c=Connection(mode='wrong_footer');w=self.worker(c,folder='worker-'+str(live))
                with self.assertRaises(ValueError):self.poll(w,'poll-'+str(live))
                with self.assertRaisesRegex(ValueError,'exit_requires_separate'):w.close()
                c.mode='exit_probe_live' if live else None
                if live:
                    with self.assertRaisesRegex(ValueError,'alive_or_exit_unresolved'):w.verify_failed_worker_exit()
                else:
                    value=w.verify_failed_worker_exit()
                    self.assertTrue(value['actual_original_worker_exit_verified'])
                    self.assertTrue((w.directory/'worker-exit-postflight-verified.json').is_file())
                self.assertTrue((w.directory/'worker-exit-postflight/reply.raw').is_file())
                self.assertEqual(len(c.commands),2)
                with self.assertRaisesRegex(ValueError,'single_exit_postflight'):w.verify_failed_worker_exit()
                self.assertNotIn('kill(',transport.WORKER_EXIT_PROBE)

    def test_invalid_close_frame_cannot_be_mistaken_for_verified_exit(self):
        c=Connection(mode='wrong_close');w=self.worker(c);self.poll(w,'poll')
        with self.assertRaisesRegex(ValueError,'close_frame'):w.close()
        self.assertTrue(w.closed and w.failed)
        self.assertFalse((w.directory/'worker-exit.json').exists())
        value=w.verify_failed_worker_exit()
        self.assertTrue(value['actual_original_worker_exit_verified'])


spec=importlib.util.spec_from_file_location('persistent_native_signed_fixture',LAB/'tests/test_native_v3_proof.py')
signed=importlib.util.module_from_spec(spec);spec.loader.exec_module(signed)


class PersistentNativeUnchangedAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):signed.NativeV3ProofTests.setUpClass()
    @classmethod
    def tearDownClass(cls):signed.NativeV3ProofTests.tearDownClass()

    def test_original_signed_native_bytes_and_first_receipts_feed_unchanged_genuine_series(self):
        f=signed.NativeV3ProofTests('runTest');f.setUp();self.addCleanup(f.doCleanups)
        capture,evidence=transport.native_providers()
        output=f.root/'persistent-series';writer=capture.DurableNativeAcquisitionSeriesV3(output,f.profile)
        for i,asset in enumerate(('DMZ','INTERNAL')):
            raw=transport.canonical(f.snapshot(asset))+b'\n'
            connection=Connection(body=raw,fragment=17,epoch=signed.T+1.95)
            point=[signed.T+1.8]
            worker=transport.PersistentNativeRootV4c(connection,asset,f.boots[asset],f.root/('worker-'+asset),
                'fixture-clock',expected_host_key_fingerprint=HOST_PIN,
                wall_ns=lambda:round(point[0]*1e9),perf_ns=lambda:round(point[0]*1e9))
            point[0]=signed.T+1.9
            connection.on_query_written=lambda:point.__setitem__(0,signed.T+2.1+i*.1)
            folder=f.root/('poll-'+asset);folder.mkdir()
            actual,receipt=worker.collect(evidence.reader_query(f.enrollment(),asset),output_directory=folder)
            self.assertEqual(actual,raw)
            self.assertNotEqual(worker.worker['pid'],f.snapshot(asset)['listener_binding']['pid'])
            self.assertEqual(json.loads(receipt)['reference_before_epoch'],signed.T+1.9)
            self.assertEqual(json.loads(receipt)['reference_received_epoch'],signed.T+2.1+i*.1)
            writer.append(asset,actual,receipt);worker.close()
        writer.finalize();files={p.name:p.read_bytes()for p in output.iterdir()}
        batch=f.batch(files);self.assertIs(type(batch),evidence.VerifiedNativeV3Series)
        result=batch.authorized_record();self.assertFalse(result['pending'])
        self.assertTrue(any(row['fact']and row['fact']['operation']=='collection_action'for row in result['events']))
        self.assertTrue(any(row['record_type']=='lineage_update'for row in result['events']))


if __name__=='__main__':unittest.main()
