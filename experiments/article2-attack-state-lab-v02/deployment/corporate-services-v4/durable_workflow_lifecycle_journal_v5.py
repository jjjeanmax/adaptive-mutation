"""Prospective SOFTWARE durable controller-hook prototype; actual admission UNCONFIGURED.

It records initiating controller WORKFLOW bodies, never server execution or
continuous syscalls. New reviewed call-site hooks and clock/custody admission
are required before this can generate any actual GT.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import threading

HERE=Path(__file__).resolve().parent
BUILDER_PATH=HERE/'workflow_lifecycle_labels_v5.py'
BUILDER_SHA='b94bb46bde25da003ed5ce1e02d40437a9b0100acd9c4dbfa1a6d72e8a486d4c'
if hashlib.sha256(BUILDER_PATH.read_bytes()).hexdigest()!=BUILDER_SHA:
    raise ValueError('reviewed_V5_lifecycle_builder_pin_changed')
if __package__:
    from . import workflow_lifecycle_labels_v5 as builder
else:
    import workflow_lifecycle_labels_v5 as builder
if Path(builder.__file__).resolve()!=BUILDER_PATH.resolve():
    raise ValueError('reviewed_V5_lifecycle_builder_path_changed')
MAX_RECORDS=512
MAX_JOURNAL_BYTES=1024*1024


def need(value,reason):
    if not value:raise ValueError(reason)


def canonical(value):return builder.canonical(value)
def sha(raw):return hashlib.sha256(raw).hexdigest()


def _new_file(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0),0o600)
    try:
        view=memoryview(raw)
        while view:
            written=os.write(fd,view);need(written>0,'durable_file_write_stalled');view=view[written:]
        os.fsync(fd)
    finally:os.close(fd)


def _directory_barrier(path):
    if os.name=='nt':return False  # No claim that Python fsync qualified Windows directory metadata.
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_DIRECTORY',0)|getattr(os,'O_NOFOLLOW',0))
    try:os.fsync(fd)
    finally:os.close(fd)
    return True


class SoftwareMarkerClock:
    """Explicit test intervals only. No actual clock conversion is supplied."""
    def __init__(self,samples):self._samples=iter(copy.deepcopy(samples))
    def sample(self):
        sample=next(self._samples)
        _validate_clock_sample(sample)
        return sample


def _validate_clock_sample(sample):
    need(type(sample)is dict and set(sample)=={'reference_interval','controller_wall_ns','controller_monotonic_ns',
                                              'independent_clock_support_ref'},'SOFTWARE_marker_clock_fields_required')
    builder._interval(sample['reference_interval'])
    for key in ('controller_wall_ns','controller_monotonic_ns'):
        need(type(sample[key])is int and sample[key]>=0,'SOFTWARE_integer_clock_required')
    need(type(sample['independent_clock_support_ref'])is str and sample['independent_clock_support_ref'],
         'independent_SOFTWARE_clock_support_reference_required')


def _advance_raw_clocks(samples,earliest,last_mono):
    for sample in samples:
        _validate_clock_sample(sample)
        lower,upper=builder._interval(sample['reference_interval'])
        earliest=max(lower,earliest if earliest is not None else lower)
        need(earliest<=upper and (last_mono is None or sample['controller_monotonic_ns']>=last_mono),
             'controller_raw_clock_chronology_inconsistent_no_retiming')
        last_mono=sample['controller_monotonic_ns']
    return earliest,last_mono


def create_actual_journal(*args,**kwargs):
    raise ValueError('ACTUAL_V5_DURABLE_CONTROLLER_HOOK_AND_CLOCK_ADMISSION_UNCONFIGURED')


def _transition(before,after):
    lower,_=builder._interval(before['reference_interval']);_,upper=builder._interval(after['reference_interval'])
    need(lower<=upper and before['controller_monotonic_ns']<=after['controller_monotonic_ns'],
         'actual_transition_clock_bracket_inconsistent')
    return ({'reference_interval':{'lower_epoch':lower,'upper_epoch':upper},
             'controller_wall_ns':before['controller_wall_ns'],
             'controller_monotonic_ns':before['controller_monotonic_ns']},
            {'before':before,'after':after,'semantics':'controller_workflow_transition_NOT_server_or_wire_execution'})


class _BodyCompletion:
    def __init__(self,scope,value,outcome):self.scope=scope;self.value=value;self.outcome=outcome


class _ExecutingMechanism:
    def __init__(self,journal,workflow_id,code,operation_id):
        self.journal=journal;self.workflow_id=workflow_id;self.code=code;self.operation_id=operation_id
        self.entered=False;self._exit_before=None;self._exit_lock_held=False
        self._originating_thread_id=threading.get_ident()
    def _require_originating_thread(self):
        need(threading.get_ident()==self._originating_thread_id,'originating_controller_thread_required_before_lock')
    def entered_first_actual_operation(self):
        """Call INSIDE the executing operation body, never at dispatch/ACK.

        In an actual reviewed implementation the boundary is local controller
        task entry at that operation's first code path. It is not server start,
        successful send, response, or the future goal of the whole packet.
        """
        self._require_originating_thread()
        need(not self.entered,'one_first_operation_marker_per_mechanism_instance')
        with self.journal._lock:
            before=self.journal.clock.sample()
            # This transition is local execution of this mechanism body, not
            # proof that the future network request was sent or server ran.
            self.entered=True
            after=self.journal.clock.sample();sample,bracket=_transition(before,after)
            self.journal._append('mechanism_actual_begin',self.workflow_id,self.code,self.operation_id,
                                 builder.BEGIN_BASIS,None,marker_sample=sample,transition_bracket=bracket)

    def complete_body(self,value=None,*,outcome='success'):
        """Use as the immediate return expression after the last joined operation.

        The wrapper takes the second sample only after this body has returned.
        Holding the writer lock across this return preserves marker order.
        """
        self._require_originating_thread()
        need(self.entered and not self._exit_lock_held,'actual_begin_and_single_exit_marker_required')
        need(outcome in ('success','handled_failure','verified_abort_after_body_exit'),'qualified_body_outcome_required')
        self.journal._lock.acquire();self._exit_lock_held=True
        try:self._exit_before=self.journal.clock.sample()
        except BaseException:
            self._release_exit_lock();raise
        return _BodyCompletion(self,value,outcome)

    def _release_exit_lock(self):
        if self._exit_lock_held:
            self._exit_lock_held=False;self.journal._lock.release()


class DurableSoftwareControllerJournalV5:
    def __init__(self,directory,template,*,controller_binding,clock,append_write=os.write,append_fsync=os.fsync):
        need(type(clock)is SoftwareMarkerClock,'actual_marker_clock_UNCONFIGURED_SOFTWARE_only')
        need(template.get('software_fixture')is True and template.get('records')==[],
             'new_SOFTWARE_template_without_existing_records_required')
        builder.build_software_interval_labels(template)
        need(set(controller_binding)=={'controller_boot_id','controller_pid','controller_start_ticks','control_nonce',
                                      'initiating_epoch_registry_ref'},'explicit_controller_and_epoch_binding_required')
        for key in ('controller_pid','controller_start_ticks'):
            need(type(controller_binding[key])is int and controller_binding[key]>0,'exact_controller_birth_required')
        for key in ('controller_boot_id','control_nonce','initiating_epoch_registry_ref'):
            need(type(controller_binding[key])is str and controller_binding[key], 'controller_epoch_binding_text_required')
        self.directory=Path(directory).absolute()
        if os.name=='nt':need(self.directory.drive.upper()=='C:','C_only_SOFTWARE_journal_required')
        need(not self.directory.exists() and not any(p.is_symlink()for p in self.directory.parents),
             'new_owned_non_symlink_directory_required_no_resume_or_overwrite')
        self.directory.mkdir(mode=0o700)
        self.template=copy.deepcopy(template);self.clock=clock;self._write=append_write;self._fsync=append_fsync
        self._lock=threading.RLock();self._rows=[];self._bytes=0;self._poisoned=False;self._closed=False
        self._active=set();self._completed=set();self._last_mono=None;self._earliest_reference=None
        self.manifest={'kind':'SOFTWARE_durable_controller_lifecycle_manifest_v5',
            'actual_admission':'UNCONFIGURED','builder_sha256_raw':BUILDER_SHA,'template':self.template,
            'controller_binding':copy.deepcopy(controller_binding),
            'target':'initiating_controller_workflow_not_server_or_child_current_state'}
        manifest_raw=canonical(self.manifest)+b'\n';self.manifest_sha256_raw=sha(manifest_raw)
        _new_file(self.directory/'manifest.json',manifest_raw)
        self._fd=os.open(self.directory/'events.jsonl',os.O_WRONLY|os.O_CREAT|os.O_EXCL|
            getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0),0o600)
        try:self.directory_barrier_qualified=_directory_barrier(self.directory)
        except BaseException:
            os.close(self._fd);self._closed=True;raise

    def _failure(self,exc,stage):
        self._poisoned=True
        receipt={'kind':'SOFTWARE_lifecycle_append_failure_custody_v5','stage':stage,
            'error_type':type(exc).__name__,'acknowledged_records':len(self._rows),
            'acknowledged_event_bytes':self._bytes,'no_synthetic_mechanism_end':True,
            'manifest_sha256_raw':self.manifest_sha256_raw,
            'actual_admission':'UNCONFIGURED','automatic_retry_or_resume':False}
        try:_new_file(self.directory/'failure-custody.json',canonical(receipt)+b'\n')
        except BaseException:pass  # The original journal is retained; missing receipt is not a clean closure.

    def _append(self,kind,wid,code=None,operation_id=None,basis=None,outcome=None,*,marker_sample=None,transition_bracket=None):
        with self._lock:
            need(not self._closed and not self._poisoned,'journal_closed_or_poisoned_no_retry')
            need(len(self._rows)<MAX_RECORDS,'bounded_lifecycle_record_limit')
            workflows={w['workflow_instance_id']:w for w in self.template['workflows']}
            need(wid in workflows,'reserved_workflow_required')
            key=(wid,code)
            if kind=='mechanism_actual_begin':
                need(code in workflows[wid]['potential_activity_codes'] and key not in self._active
                     and key not in self._completed,'registered_new_mechanism_instance_required')
            elif kind=='mechanism_actual_end':need(key in self._active,'verified_started_mechanism_required_before_end')
            try:
                sample=self.clock.sample()if marker_sample is None else marker_sample
                raw_samples=[sample]if transition_bracket is None else[transition_bracket['before'],transition_bracket['after']]
                earliest,last_mono=_advance_raw_clocks(raw_samples,self._earliest_reference,self._last_mono)
            except BaseException as exc:
                self._failure(exc,'marker_clock');raise
            row=builder.software_fixture_record(self._rows,event_type=kind,workflow_instance_id=wid,
                activity_code=code,operation_instance_id=operation_id,boundary_basis=basis,outcome=outcome,
                **{k:sample[k]for k in ('reference_interval','controller_wall_ns','controller_monotonic_ns')})
            row['transition_clock_bracket']=transition_bracket
            if transition_bracket is None:row['control_clock_support_ref']=sample['independent_clock_support_ref']
            row['journal_manifest_sha256_raw']=self.manifest_sha256_raw
            row['record_sha256']=builder.digest({k:v for k,v in row.items()if k!='record_sha256'})
            raw=canonical(row)+b'\n';need(self._bytes+len(raw)<=MAX_JOURNAL_BYTES,'bounded_lifecycle_byte_limit')
            try:
                view=memoryview(raw)
                while view:
                    written=self._write(self._fd,view)
                    need(type(written)is int and 0<written<=len(view),'journal_append_write_stalled')
                    view=view[written:]
                self._fsync(self._fd)
            except BaseException as exc:
                self._failure(exc,'append_or_fsync');raise
            self._rows.append(row);self._bytes+=len(raw);self._last_mono=last_mono
            self._earliest_reference=earliest
            if kind=='mechanism_actual_begin':self._active.add(key)
            elif kind=='mechanism_actual_end':self._active.remove(key);self._completed.add(key)
            return copy.deepcopy(row)

    def control_event(self,kind,workflow_instance_id):
        need(kind in ('request_recorded','ACK_requested','ACK_observed','task_timeout','controller_exited'),
             'control_event_cannot_forge_mechanism_boundary')
        return self._append(kind,workflow_instance_id)

    def run_synchronous_mechanism(self,workflow_instance_id,activity_code,operation_instance_id,body):
        """No begin at dispatch. Body must call the hook at first actual entry.

        This contract is synchronous/joined controller task scope. An arbitrary
        background server job cannot be ended by this wrapper's return.
        """
        scope=_ExecutingMechanism(self,workflow_instance_id,activity_code,operation_instance_id)
        try:value=body(scope)
        except BaseException as exc:
            scope._release_exit_lock()
            # Neither an exception, process exit nor a timeout fabricates an
            # end. An explicitly handled failure can return complete_body().
            if isinstance(exc,TimeoutError)and not self._poisoned:self.control_event('task_timeout',workflow_instance_id)
            raise
        try:
            need(scope.entered,'body_return_without_actual_first_operation_marker')
            need(type(value)is _BodyCompletion and value.scope is scope and scope._exit_lock_held,
                 'inside_body_pre_return_and_actual_return_bracket_required')
            after=self.clock.sample();sample,bracket=_transition(scope._exit_before,after)
            self._append('mechanism_actual_end',workflow_instance_id,activity_code,operation_instance_id,
                         builder.END_BASIS,value.outcome,marker_sample=sample,transition_bracket=bracket)
            return value.value
        finally:scope._release_exit_lock()

    def close(self):
        with self._lock:
            if self._closed:return
            self._closed=True
            try:
                if not self._poisoned:
                    os.fsync(self._fd)
                    raw=(self.directory/'events.jsonl').read_bytes()
                    footer={'kind':'SOFTWARE_lifecycle_raw_journal_closed_v5','record_count':len(self._rows),
                        'manifest_sha256_raw':self.manifest_sha256_raw,
                        'events_sha256_raw':sha(raw),'last_record_sha256':None if not self._rows else self._rows[-1]['record_sha256'],
                        'unended_mechanisms':[list(k)for k in sorted(self._active)],
                        'raw_custody_closure_is_not_mechanism_end':True,'actual_admission':'UNCONFIGURED',
                        'directory_metadata_barrier_qualified':self.directory_barrier_qualified}
                    _new_file(self.directory/'closed.json',canonical(footer)+b'\n');_directory_barrier(self.directory)
            finally:os.close(self._fd)

    def abandon_for_software_crash(self):
        """Close test-owned FD without a footer or invented lifecycle boundary."""
        with self._lock:
            if not self._closed:os.close(self._fd);self._closed=True


def read_software_recovery_candidate(directory):
    """Read-only recovery. Retain tail bytes; never truncate, resume or mint GT."""
    directory=Path(directory)
    for name in ('manifest.json','events.jsonl'):
        path=directory/name
        need(not path.is_symlink() and stat.S_ISREG(path.stat().st_mode),'original_regular_journal_files_required')
    manifest_raw=(directory/'manifest.json').read_bytes();manifest=json.loads(manifest_raw)
    need(manifest['kind']=='SOFTWARE_durable_controller_lifecycle_manifest_v5'
         and manifest['actual_admission']=='UNCONFIGURED'and manifest['builder_sha256_raw']==BUILDER_SHA,
         'exact_SOFTWARE_journal_manifest_required')
    raw=(directory/'events.jsonl').read_bytes();need(len(raw)<=MAX_JOURNAL_BYTES,'bounded_recovery_read_required')
    lines=raw.splitlines(keepends=True);rows=[];tail=b''
    for index,line in enumerate(lines):
        if not line.endswith(b'\n'):
            need(index==len(lines)-1,'only_final_partial_record_can_be_retained_as_tail');tail=line;break
        rows.append(json.loads(line))
    need(len(rows)<=MAX_RECORDS,'bounded_recovery_record_count')
    need(all(row.get('journal_manifest_sha256_raw')==sha(manifest_raw)for row in rows),
         'lifecycle_record_manifest_identity_binding_changed')
    earliest=last_mono=None
    for row in rows:
        bracket=row['transition_clock_bracket']
        if row['event_type']in('mechanism_actual_begin','mechanism_actual_end'):
            need(type(bracket)is dict and set(bracket)=={'before','after','semantics'}and
                 bracket['semantics']=='controller_workflow_transition_NOT_server_or_wire_execution',
                 'original_lifecycle_transition_clock_bracket_required')
            sample,reconstructed=_transition(bracket['before'],bracket['after'])
            need(canonical(sample)==canonical({k:row[k]for k in
                 ('reference_interval','controller_wall_ns','controller_monotonic_ns')}),
                 'original_transition_union_or_raw_times_changed')
            raw_samples=[bracket['before'],bracket['after']]
        else:
            need(bracket is None,'control_event_cannot_attest_lifecycle_transition')
            raw_samples=[{**{k:row[k]for k in('reference_interval','controller_wall_ns','controller_monotonic_ns')},
                          'independent_clock_support_ref':row['control_clock_support_ref']}]
        earliest,last_mono=_advance_raw_clocks(raw_samples,earliest,last_mono)
    failure_path=directory/'failure-custody.json';footer_path=directory/'closed.json'
    failure=json.loads(failure_path.read_bytes())if failure_path.exists()else None
    if failure is not None:need(failure['manifest_sha256_raw']==sha(manifest_raw),'failure_custody_manifest_changed')
    ack_count=len(rows)if failure is None else failure['acknowledged_records']
    need(type(ack_count)is int and 0<=ack_count<=len(rows),'acknowledged_prefix_count_invalid')
    candidate=copy.deepcopy(manifest['template']);candidate['records']=rows[:ack_count]
    labels=builder.build_software_interval_labels(candidate)
    if footer_path.exists():
        footer=json.loads(footer_path.read_bytes())
        need(failure is None and not tail and footer['record_count']==len(rows)
             and footer['manifest_sha256_raw']==sha(manifest_raw)
             and footer['events_sha256_raw']==sha(raw)
             and footer['last_record_sha256']==(None if not rows else rows[-1]['record_sha256']),
             'original_journal_footer_or_bytes_changed')
        custody='CLOSED_raw_journal_NOT_actual_GT_or_all_tasks_ended'
    else:custody='UNCLOSED_originals_retained_NOT_actual_GT'
    return {'kind':'SOFTWARE_lifecycle_recovery_candidate_v5','custody_status':custody,
        'events_sha256_raw':sha(raw),'complete_raw_records':len(rows),'acknowledged_candidate_records':ack_count,
        'unacknowledged_complete_records_retained':len(rows)-ack_count,'partial_tail_bytes_retained':len(tail),
        'partial_tail_sha256_raw':sha(tail),'candidate_journal':candidate,'SOFTWARE_interval_labels':labels,
        'actual_admission':'UNCONFIGURED','automatic_retry_truncation_resume_or_end_fill':False}
