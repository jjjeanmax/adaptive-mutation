"""SOFTWARE-only lifecycle truth regressions; no actual journals or sources."""
import copy
import sys
from pathlib import Path
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/corporate-services-v4'))
import workflow_lifecycle_labels_v5 as m


def identity(*,scope='scope-A',parent='parent-A'):
    return dict(source_family='SOFTWARE-native',initiating_entity_id='entity-A',
        parent_server_session_id=parent,session_epoch_id='session-epoch-A',target_scope_id=scope,
        experiment_run_id='SOFTWARE-run',reference_clock_id='SOFTWARE-reference-clock')


def journal(*,complete=True):
    return dict(schema_version=1,kind='SOFTWARE_controller_lifecycle_journal_v5',software_fixture=True,
        reference_clock_id='SOFTWARE-reference-clock',activity_codes=['inventory','read'],
        workflows=[],records=[],registered_ticks=[],private_experimental_context={'role':'BENIGN','seed':11},
        roster=dict(complete=complete,workflow_instance_ids=[],
            registered_horizon=dict(lower_epoch=0,upper_epoch=100),
            covered_identities=[identity()],covered_activity_codes=['inventory','read']))


def workflow(j,wid,codes=('inventory',),*,bound=None,held=False):
    j['workflows'].append(dict(workflow_instance_id=wid,initiator_identity=identity()if bound is None else bound,
        potential_activity_codes=list(codes),temporal_semantics='prospectively_declared_held_mode'if held else'operation_bounded_task'))
    j['roster']['workflow_instance_ids'].append(wid)


def marker(j,wid,kind,lo,hi=None,*,code=None,operation='operation-1',outcome=None):
    lifecycle=kind in ('mechanism_actual_begin','mechanism_actual_end')
    row=m.software_fixture_record(j['records'],event_type=kind,workflow_instance_id=wid,
        reference_interval=dict(lower_epoch=lo,upper_epoch=lo if hi is None else hi),
        controller_wall_ns=1000000+len(j['records']),controller_monotonic_ns=1000000+len(j['records']),
        activity_code=code if lifecycle else None,operation_instance_id=operation if lifecycle else None,
        boundary_basis=(m.BEGIN_BASIS if kind=='mechanism_actual_begin'else m.END_BASIS)if lifecycle else None,
        outcome=outcome)
    j['records'].append(row)


def ticks(j,*times,bound=None):
    j['registered_ticks']=[dict(tick_id='original-tick-'+str(i),scheduled_decision_epoch=t,
        identity=identity()if bound is None else bound)for i,t in enumerate(times)]


def values(result,code='inventory'):
    return [row['by_activity_code'][code]['value']for row in result['labels']]


class LifecycleIntervalV5Tests(unittest.TestCase):
    def test_point_boundaries_are_half_open_and_all_original_ticks_remain(self):
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_begin',2,code='inventory')
        marker(j,'w','mechanism_actual_end',6,code='inventory',outcome='success')
        ticks(j,0,2,4,6,8)
        result=m.build_software_interval_labels(j)
        self.assertEqual(values(result),[0,1,1,0,0])
        self.assertEqual(result['denominator_registered_ticks'],5)
        self.assertEqual(result['known_ticks_by_code'],{'inventory':5,'read':5})
        self.assertFalse(result['old_six_class_labels_changed'])

    def test_independent_uncertainty_and_overlapping_bands_never_use_midpoint(self):
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_begin',2,4,code='inventory')
        marker(j,'w','mechanism_actual_end',6,8,code='inventory',outcome='success')
        ticks(j,1,2,3,4,5,6,7,8)
        self.assertEqual(values(m.build_software_interval_labels(j)),[0,None,None,1,1,None,None,0])
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_begin',4,6,code='inventory')
        marker(j,'w','mechanism_actual_end',5,7,code='inventory',outcome='success')
        ticks(j,3,4,5,6,7)
        self.assertEqual(values(m.build_software_interval_labels(j)),[0,None,None,None,0])

    def test_concurrent_jobs_are_OR_and_one_positive_survives_incomplete_roster(self):
        j=journal(complete=False);workflow(j,'w1');workflow(j,'w2')
        marker(j,'w1','mechanism_actual_begin',2,code='inventory',operation='op1')
        marker(j,'w2','mechanism_actual_begin',4,code='inventory',operation='op2')
        marker(j,'w1','mechanism_actual_end',6,code='inventory',operation='op1',outcome='success')
        marker(j,'w2','mechanism_actual_end',8,code='inventory',operation='op2',outcome='handled_failure')
        ticks(j,1,3,5,7,8)
        self.assertEqual(values(m.build_software_interval_labels(j)),[None,1,1,1,None])

    def test_role_permutation_and_hidden_intent_never_change_activity_labels(self):
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_begin',2,code='inventory')
        marker(j,'w','mechanism_actual_end',6,code='inventory',outcome='success')
        ticks(j,1,3,7)
        other=copy.deepcopy(j);other['private_experimental_context']={'role':'FULL','seed':978,'compromised':True}
        left,right=m.build_software_interval_labels(j),m.build_software_interval_labels(other)
        self.assertEqual(left['labels'],right['labels'])
        self.assertNotEqual(left['journal_canonical_sha256'],right['journal_canonical_sha256'])
        self.assertFalse(right['experimental_role_or_intent_used'])

    def test_lost_ACK_does_not_erase_actual_markers_but_ACK_alone_is_not_start(self):
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_begin',2,code='inventory')
        marker(j,'w','mechanism_actual_end',6,code='inventory',outcome='success')
        ticks(j,3)
        self.assertEqual(values(m.build_software_interval_labels(j)),[1])
        j=journal();workflow(j,'w')
        marker(j,'w','request_recorded',1);marker(j,'w','ACK_requested',1.2);marker(j,'w','ACK_observed',1.4)
        ticks(j,2,4)
        self.assertEqual(values(m.build_software_interval_labels(j)),[None,None])

    def test_timeout_and_process_exit_are_not_verified_mechanism_end(self):
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_begin',2,code='inventory')
        marker(j,'w','task_timeout',5);marker(j,'w','controller_exited',6)
        ticks(j,1,3,5,8,50)
        self.assertEqual(values(m.build_software_interval_labels(j)),[0,None,None,None,None])

    def test_planned_packet_codes_need_separate_first_actual_operation_markers(self):
        j=journal();workflow(j,'packet',('inventory','read'),held=True)
        marker(j,'packet','mechanism_actual_begin',2,code='inventory',operation='inventory-op')
        marker(j,'packet','mechanism_actual_end',12,code='inventory',operation='inventory-op',outcome='success')
        ticks(j,3,7)
        result=m.build_software_interval_labels(j)
        self.assertEqual(values(result,'inventory'),[1,1])
        self.assertEqual(values(result,'read'),[None,None])
        self.assertEqual(result['known_ticks_by_code'],{'inventory':2,'read':0})
        # A later independently marked read does not backdate it to packet start.
        marker(j,'packet','mechanism_actual_begin',20,code='read',operation='read-op')
        marker(j,'packet','mechanism_actual_end',24,code='read',operation='read-op',outcome='success')
        self.assertEqual(values(m.build_software_interval_labels(j),'read'),[0,0])

    def test_uncertain_scope_blocks_only_potential_identity_and_does_not_create_positive(self):
        j=journal();workflow(j,'w',bound=identity(scope=None))
        marker(j,'w','mechanism_actual_begin',2,code='inventory')
        marker(j,'w','mechanism_actual_end',6,code='inventory',outcome='success')
        ticks(j,3)
        self.assertEqual(values(m.build_software_interval_labels(j)),[None])
        j['roster']['covered_identities'].append(identity(parent='different-parent'))
        ticks(j,3,bound=identity(parent='different-parent'))
        self.assertEqual(values(m.build_software_interval_labels(j)),[0])
        ticks(j,3,bound=identity(scope=None))
        result=m.build_software_interval_labels(j)
        self.assertEqual(values(result),[None]);self.assertEqual(values(result,'read'),[None])

    def test_empty_complete_registered_namespace_is_absence_not_benign_or_q0(self):
        j=journal();ticks(j,2,4)
        result=m.build_software_interval_labels(j)
        self.assertEqual(values(result),[0,0]);self.assertEqual(values(result,'read'),[0,0])
        self.assertNotIn('q0',repr(result))
        j['roster']['complete']=False
        self.assertEqual(values(m.build_software_interval_labels(j)),[None,None])

    def test_missing_start_can_only_prove_inactive_after_actual_end(self):
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_end',5,6,code='inventory',outcome='handled_failure')
        ticks(j,2,5,6,7)
        self.assertEqual(values(m.build_software_interval_labels(j)),[None,None,0,0])

    def test_hash_chain_clock_types_and_impossible_order_fail_closed(self):
        j=journal();workflow(j,'w')
        marker(j,'w','mechanism_actual_begin',8,code='inventory')
        marker(j,'w','mechanism_actual_end',5,code='inventory',outcome='success');ticks(j,4)
        with self.assertRaisesRegex(m.LifecycleContractError,'reference_chronology|definitely_before'):m.build_software_interval_labels(j)
        j=journal();workflow(j,'w');marker(j,'w','mechanism_actual_begin',2,code='inventory');ticks(j,3)
        j['records'][0]['reference_interval']['lower_epoch']=1
        with self.assertRaisesRegex(m.LifecycleContractError,'hash_chain'):m.build_software_interval_labels(j)
        j=journal();ticks(j,True)
        with self.assertRaisesRegex(m.LifecycleContractError,'finite_nonnegative'):m.build_software_interval_labels(j)

    def test_global_reference_chronology_refuses_cross_workflow_reversal_without_retiming(self):
        j=journal();workflow(j,'w1');workflow(j,'w2')
        marker(j,'w1','mechanism_actual_begin',10,code='inventory',operation='op1')
        marker(j,'w1','mechanism_actual_end',20,code='inventory',operation='op1',outcome='success')
        marker(j,'w2','mechanism_actual_begin',1,code='inventory',operation='op2')
        marker(j,'w2','mechanism_actual_end',5,code='inventory',operation='op2',outcome='success')
        ticks(j,2,12)
        original=copy.deepcopy(j['records'])
        with self.assertRaisesRegex(m.LifecycleContractError,'reference_chronology'):
            m.build_software_interval_labels(j)
        self.assertEqual(j['records'],original)

    def test_actual_journal_and_forged_timeout_end_are_unconfigured_or_rejected(self):
        with self.assertRaisesRegex(m.LifecycleContractError,'ACTUAL.*UNCONFIGURED'):
            m.build_actual_interval_labels({'kind':'actual_controller_journal'})
        j=journal();j['software_fixture']=False
        with self.assertRaisesRegex(m.LifecycleContractError,'explicit_SOFTWARE'):m.build_software_interval_labels(j)
        j=journal();workflow(j,'w');marker(j,'w','mechanism_actual_begin',2,code='inventory')
        marker(j,'w','mechanism_actual_end',6,code='inventory',outcome='success')
        j['records'][-1]['boundary_basis']='timeout_elapsed'
        j['records'][-1]['record_sha256']=m.digest({k:v for k,v in j['records'][-1].items()if k!='record_sha256'})
        ticks(j,3)
        with self.assertRaisesRegex(m.LifecycleContractError,'actual_first_operation_or_actual_body_exit'):
            m.build_software_interval_labels(j)


if __name__=='__main__':unittest.main(verbosity=2)
