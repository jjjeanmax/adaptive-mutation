"""Portable real-file SOFTWARE hook/crash tests; no source, VM or actual GT."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/corporate-services-v4'))
import durable_workflow_lifecycle_journal_v5 as h
import test_workflow_lifecycle_labels_v5 as f
BINDING=dict(controller_boot_id='SOFTWARE-USERS-boot',controller_pid=101,controller_start_ticks=202,
             control_nonce='SOFTWARE-owned-nonce',initiating_epoch_registry_ref='SOFTWARE-parent-SID-scope-epoch-registry')

def clock(times):
    return h.SoftwareMarkerClock([dict(reference_interval=dict(lower_epoch=t,upper_epoch=t),
        controller_wall_ns=round(t*1e9),controller_monotonic_ns=round(t*1e9),
        independent_clock_support_ref='SOFTWARE-independent-clock-support')for t in times])

def template():
    j=f.journal();f.workflow(j,'w',('inventory','read'));f.ticks(j,1,3,7)
    return j

def child_crash(path):
    journal=h.DurableSoftwareControllerJournalV5(path,template(),controller_binding=BINDING,clock=clock([2,2]))
    def body(scope):scope.entered_first_actual_operation();os._exit(23)
    journal.run_synchronous_mechanism('w','inventory','op',body)

def child_thread_boundary(path):
    journal=h.DurableSoftwareControllerJournalV5(path,template(),controller_binding=BINDING,clock=clock([2,2,6,6]))
    try:
        def body(scope):
            scope.entered_first_actual_operation();errors=[]
            def wrong_thread():
                for function in (scope.entered_first_actual_operation,scope.complete_body):
                    try:function()
                    except ValueError as exc:errors.append(str(exc))
            thread=threading.Thread(target=wrong_thread,daemon=True);thread.start();thread.join(.5)
            if thread.is_alive():os._exit(42)
            if errors!=['originating_controller_thread_required_before_lock']*2:os._exit(43)
            return scope.complete_body('done')
        if journal.run_synchronous_mechanism('w','inventory','op',body)!='done':os._exit(44)
        journal.close()
    except BaseException:os._exit(45)

class DurableLifecycleHookTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)/'journal'
    def create(self,times,**kwargs):
        return h.DurableSoftwareControllerJournalV5(self.root,template(),controller_binding=BINDING,clock=clock(times),**kwargs)

    def test_first_body_entry_and_actual_return_are_bracketed_before_fsync(self):
        journal=self.create([2,2,6,6]);calls=[]
        def body(scope):
            scope.entered_first_actual_operation();calls.append('SOFTWARE-operation-entered')
            return scope.complete_body('done')
        self.assertEqual(journal.run_synchronous_mechanism('w','inventory','op',body),'done');journal.close()
        recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(calls,['SOFTWARE-operation-entered']);self.assertEqual(recovered['complete_raw_records'],2)
        rows=recovered['candidate_journal']['records']
        self.assertEqual([r['event_type']for r in rows],['mechanism_actual_begin','mechanism_actual_end'])
        self.assertTrue(all(r['transition_clock_bracket']['before']['independent_clock_support_ref']for r in rows))
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[0,1,0])
        self.assertIn('NOT_actual_GT',recovered['custody_status'])

    def test_request_ACK_and_packet_completion_do_not_start_future_read(self):
        journal=self.create([.5,1,2,2,6,6])
        journal.control_event('request_recorded','w');journal.control_event('ACK_observed','w')
        def body(scope):scope.entered_first_actual_operation();return scope.complete_body()
        journal.run_synchronous_mechanism('w','inventory','op',body);journal.close()
        recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels'],'read'),[None,None,None])
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[0,1,0])

    def test_cross_thread_entry_and_complete_are_rejected_before_any_lock(self):
        # A separate bounded SOFTWARE process cannot strand the test runner if
        # the originating-thread guard regresses into the original RLock bug.
        result=subprocess.run([sys.executable,'-B',str(Path(__file__)),
            '--SOFTWARE-thread-boundary-child',str(self.root)],capture_output=True,timeout=5,check=False)
        self.assertEqual(result.returncode,0)
        recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(recovered['complete_raw_records'],2)
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[0,1,0])

    def test_real_owned_software_child_crash_retains_begin_without_inventing_end(self):
        result=subprocess.run([sys.executable,'-B',str(Path(__file__)), '--SOFTWARE-crash-child',str(self.root)],
            capture_output=True,timeout=5,check=False)
        self.assertEqual(result.returncode,23)
        recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(recovered['complete_raw_records'],1)
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[0,None,None])
        self.assertFalse((self.root/'closed.json').exists())
        self.assertIn('UNCLOSED',recovered['custody_status'])

    def test_partial_append_is_retained_and_poison_prevents_retry_or_operation(self):
        calls=[];writes=[]
        def partial(fd,view):
            if not writes:writes.append(True);return os.write(fd,view[:37])
            raise OSError('SOFTWARE_partial_write')
        journal=self.create([2,2],append_write=partial)
        def body(scope):scope.entered_first_actual_operation();calls.append('must-not-run')
        with self.assertRaises(OSError):journal.run_synchronous_mechanism('w','inventory','op',body)
        with self.assertRaisesRegex(ValueError,'poisoned'):journal.control_event('ACK_observed','w')
        journal.close();before=(self.root/'events.jsonl').read_bytes()
        recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(calls,[]);self.assertEqual(recovered['acknowledged_candidate_records'],0)
        self.assertEqual(recovered['partial_tail_bytes_retained'],37)
        self.assertEqual(before,(self.root/'events.jsonl').read_bytes())
        self.assertFalse(recovered['automatic_retry_truncation_resume_or_end_fill'])

    def test_complete_write_without_fsync_ack_is_quarantined_not_promoted(self):
        def failed_fsync(fd):raise OSError('SOFTWARE_fsync_failure')
        journal=self.create([2,2],append_fsync=failed_fsync);calls=[]
        def body(scope):scope.entered_first_actual_operation();calls.append('must-not-run')
        with self.assertRaises(OSError):journal.run_synchronous_mechanism('w','inventory','op',body)
        journal.close();recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(calls,[]);self.assertEqual(recovered['complete_raw_records'],1)
        self.assertEqual(recovered['unacknowledged_complete_records_retained'],1)
        self.assertEqual(recovered['acknowledged_candidate_records'],0)
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[None,None,None])

    def test_timeout_or_unqualified_return_cannot_supply_end_marker(self):
        journal=self.create([2,2,5])
        def body(scope):scope.entered_first_actual_operation();raise TimeoutError('SOFTWARE-timeout')
        with self.assertRaises(TimeoutError):journal.run_synchronous_mechanism('w','inventory','op',body)
        journal.close();recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual([r['event_type']for r in recovered['candidate_journal']['records']],
                         ['mechanism_actual_begin','task_timeout'])
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[0,None,None])
        self.assertEqual(json.loads((self.root/'closed.json').read_bytes())['unended_mechanisms'],[['w','inventory']])

    def test_explicit_handled_failure_returns_after_body_exit_not_as_malice(self):
        journal=self.create([2,2,6,6])
        def body(scope):
            scope.entered_first_actual_operation()
            try:raise ValueError('SOFTWARE-operation-failed')
            except ValueError:return scope.complete_body(None,outcome='handled_failure')
        journal.run_synchronous_mechanism('w','inventory','op',body);journal.close()
        recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(recovered['candidate_journal']['records'][-1]['outcome'],'handled_failure')
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[0,1,0])

    def test_concurrent_jobs_preserve_global_marker_order_and_OR_truth(self):
        j=template();f.workflow(j,'w2',('inventory',));entered=threading.Event();second=threading.Event();first_done=threading.Event()
        journal=h.DurableSoftwareControllerJournalV5(self.root,j,controller_binding=BINDING,
            clock=clock([2,2,3,3,6,6,8,8]));errors=[]
        def run_first():
            try:
                def body(scope):
                    scope.entered_first_actual_operation();entered.set();self.assertTrue(second.wait(2));return scope.complete_body()
                journal.run_synchronous_mechanism('w','inventory','op1',body);first_done.set()
            except BaseException as exc:errors.append(exc)
        def run_second():
            try:
                self.assertTrue(entered.wait(2))
                def body(scope):
                    scope.entered_first_actual_operation();second.set();self.assertTrue(first_done.wait(2));return scope.complete_body()
                journal.run_synchronous_mechanism('w2','inventory','op2',body)
            except BaseException as exc:errors.append(exc)
        threads=[threading.Thread(target=run_first),threading.Thread(target=run_second)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(4);self.assertFalse(thread.is_alive())
        self.assertEqual(errors,[]);journal.close();recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual([r['workflow_instance_id']for r in recovered['candidate_journal']['records']],['w','w2','w','w2'])
        self.assertEqual(f.values(recovered['SOFTWARE_interval_labels']),[0,1,1])

    def test_manifest_identity_tamper_existing_directory_and_actual_admission_fail_closed(self):
        journal=self.create([]);journal.close()
        with self.assertRaisesRegex(ValueError,'new_owned'):
            self.create([])
        path=self.root/'manifest.json';manifest=json.loads(path.read_bytes())
        manifest['template']['workflows'][0]['initiator_identity']['parent_server_session_id']='other-parent'
        path.write_bytes(h.canonical(manifest)+b'\n')
        with self.assertRaisesRegex(ValueError,'footer_or_bytes_changed'):h.read_software_recovery_candidate(self.root)
        with self.assertRaisesRegex(ValueError,'ACTUAL.*UNCONFIGURED'):h.create_actual_journal()

    def test_writer_checks_every_raw_before_after_sample_not_only_union_bounds(self):
        j=template();f.workflow(j,'w2',('inventory',))
        samples=[dict(reference_interval=dict(lower_epoch=lo,upper_epoch=hi),
            controller_wall_ns=i,controller_monotonic_ns=i,independent_clock_support_ref='SOFTWARE-independent')
            for i,(lo,hi)in enumerate([(10,20),(100,110),(50,60),(70,80)],1)]
        journal=h.DurableSoftwareControllerJournalV5(self.root,j,controller_binding=BINDING,
                                                    clock=h.SoftwareMarkerClock(samples))
        def first(scope):scope.entered_first_actual_operation();raise RuntimeError('SOFTWARE-unqualified-exit')
        with self.assertRaises(RuntimeError):journal.run_synchronous_mechanism('w','inventory','op1',first)
        calls=[]
        def second(scope):scope.entered_first_actual_operation();calls.append('must-not-run')
        with self.assertRaisesRegex(ValueError,'raw_clock_chronology'):
            journal.run_synchronous_mechanism('w2','inventory','op2',second)
        journal.close();recovered=h.read_software_recovery_candidate(self.root)
        self.assertEqual(calls,[]);self.assertEqual(recovered['complete_raw_records'],1)
        self.assertFalse((self.root/'closed.json').exists())

    def test_recovery_refuses_hash_consistent_impossible_raw_brackets_even_if_unions_pass(self):
        j=template();f.workflow(j,'w2',('inventory',))
        def sample(lo,hi,i):return dict(reference_interval=dict(lower_epoch=lo,upper_epoch=hi),
            controller_wall_ns=i,controller_monotonic_ns=i,independent_clock_support_ref='SOFTWARE-independent')
        journal=h.DurableSoftwareControllerJournalV5(self.root,j,controller_binding=BINDING,
            clock=h.SoftwareMarkerClock([sample(10,20,1),sample(100,110,2)]))
        def first(scope):scope.entered_first_actual_operation();raise RuntimeError('SOFTWARE-unqualified-exit')
        with self.assertRaises(RuntimeError):journal.run_synchronous_mechanism('w','inventory','op1',first)
        journal.abandon_for_software_crash()
        aggregate,bracket=h._transition(sample(50,60,3),sample(70,80,4))
        row=h.builder.software_fixture_record(journal._rows,event_type='mechanism_actual_begin',
            workflow_instance_id='w2',activity_code='inventory',operation_instance_id='op2',
            boundary_basis=h.builder.BEGIN_BASIS,**aggregate)
        row.update(transition_clock_bracket=bracket,journal_manifest_sha256_raw=journal.manifest_sha256_raw)
        row['record_sha256']=h.builder.digest({k:v for k,v in row.items()if k!='record_sha256'})
        with (self.root/'events.jsonl').open('ab')as stream:stream.write(h.canonical(row)+b'\n')
        # The old aggregate-only check accepts [10,110] then [50,80].
        candidate=copy.deepcopy(j);candidate['records']=journal._rows+[row]
        h.builder.build_software_interval_labels(candidate)
        with self.assertRaisesRegex(ValueError,'raw_clock_chronology'):
            h.read_software_recovery_candidate(self.root)


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--SOFTWARE-crash-child':child_crash(Path(sys.argv[2]))
    elif len(sys.argv)==3 and sys.argv[1]=='--SOFTWARE-thread-boundary-child':child_thread_boundary(Path(sys.argv[2]))
    else:unittest.main(verbosity=2)
