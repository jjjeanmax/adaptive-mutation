"""Software controls for the owner-side /10 audit. No production measurements."""
from copy import deepcopy
import json
import unittest

from . import external_gate as gate, test_incident_gate as records, test_task_lineage as setup
from .holder_report import aggregate
from .matched_controls import QueueControls
from .operation_validation import OperationAudit


KEY = ('host','session','epoch','scope','clock','task')


def audit(events,labels,invalid=False):
    controls = QueueControls(session_wide=True)
    controls.invalid_registration = invalid
    for stamp,version,token in events:
        controls.registrations[KEY].add((stamp,version,token,'0'*64))
        controls.owners[controls.operation(KEY,token)].add(KEY)
    return OperationAudit(controls,{KEY:(0,10,4,41)},{KEY:labels},{KEY:'owner'},{'owner':'ordinary_control'})


def finish(a):
    receipt = {'per_phase':{}}
    return a.report(receipt)


def labels(p='q0'):
    return [(0,41,'benign',p,False)]


class OperationTests(unittest.TestCase):
    def test_denominator_includes_missing_first_prediction_and_same_phase_switch(self):
        obj = audit([(10,1,'one'),(30,2,'two')],labels())
        self.assertEqual(list(obj.pending),[(KEY,10),(KEY,30)])
        for tick in (10,20,30,40):
            obj.observe(KEY,tick,'q0',None,None,None,
                        dict(ticks=1,received=0,current=0,unresolved=1,missing=1,excluded=0))
        report = finish(obj)
        ordinary = report['per_phase']['q0']
        self.assertEqual(ordinary['units'],2)
        self.assertEqual(ordinary['missing_predictions'],2)
        self.assertEqual(ordinary['current_correct_count_bounds'],[0,2])
        self.assertEqual(ordinary['truth_exclusion_count_bounds'],[0,2])
        self.assertIn('operations:q0:no_receiver_evidence',report['missing'])

    def test_same_phase_cannot_double_count_one_version_after_unknown_interval(self):
        segments = [(0,11,'benign','q0',True),(11,24,'unknown',None,False),
                    (24,35,'benign','q0',True),(35,41,'incident','q4',True)]
        obj = audit([(0,1,'one')],segments)
        self.assertEqual(list(obj.pending),[(KEY,10),(KEY,40)])
        self.assertEqual(len(obj.selected),1)

    def test_unknown_missing_short_reused_and_conflicting_versions(self):
        for events,reason in (
            ([], 'unknown_version'),
            ([(1,1,'one'),(3,2,'two')],'no_labelled_tick_for_version'),
            ([(2,1,'one'),(2,2,'two')],'conflicting_registrations'),
            ([(1,2,'one')],'conflicting_registrations'),
            ([(1,1,'one'),(11,2,'one')],'conflicting_registrations')):
            self.assertIn('operations:'+reason,finish(audit(events,labels()))['missing'])
        self.assertIn('operations:invalid_registration',
                      finish(audit([(0,1,'one')],labels(),invalid=True))['missing'])

    def test_unchanged_phase_cannot_extend_previous_version_to_boundary(self):
        for received,units in ((11,1),(12,0),(13,0)):
            obj = audit([(1,1,'one'),(12,2,'two')],labels())
            claim = dict(status='verified',operation_id='one',operation_version=1,
                         context_sha256='0'*64,asof_ns=1,evidence_id='e')
            row = dict(tick_ns=10,phases=['q0'],operation_binding=claim,context_only_evidence_ids=['e'])
            saved = deepcopy(row)
            obj.observe(KEY,10,'q0',row,10,received,dict(ticks=1,current=1,received=1))
            self.assertEqual(row,saved)
            report = finish(obj)
            self.assertEqual(report['per_phase']['q0']['current_correct_count_bounds'],[units,units])
            self.assertEqual('operations:expired_version_at_delivery' in report['missing'],not units)

    def test_receipt_missing_replaced_at_issue_and_before_tick(self):
        obj = audit([(1,1,'one'),(22,2,'two')],labels())
        claim = dict(status='verified',operation_id='one',operation_version=1,
                     context_sha256='0'*64,asof_ns=1,evidence_id='e')
        row = dict(tick_ns=20,phases=['q0'],operation_binding=claim,context_only_evidence_ids=['e'])
        self.assertTrue(obj.current(KEY,20,row,21,None))
        self.assertFalse(obj.current(KEY,20,row,22,None))
        self.assertFalse(obj.current(KEY,30,dict(row,tick_ns=30),30,30))
        other = dict(row,operation_binding=dict(claim,operation_id='other'))
        self.assertFalse(obj.current(KEY,20,other,20,21))
        self.assertEqual(obj.during_delivery,0)

    def test_transition_requires_current_last_tick_of_first_state(self):
        from .transition_endpoint import _side, _add, _empty
        obj = audit([(1,1,'one'),(22,2,'two')],labels())
        rows, arrivals = {}, {}
        for tick, phase, version in ((10,'q1',1),(20,'q1',1),(30,'q2',2)):
            claim = dict(status='verified',operation_id='one' if version==1 else 'two',
                         operation_version=version,context_sha256='0'*64,
                         asof_ns=1 if version==1 else 22,evidence_id='e')
            rows[KEY,tick] = dict(tick_ns=tick,issued_ns=tick,phases=[phase],
                context_only_phases=[phase],operation_binding=claim,context_only_evidence_ids=['e'],
                valid_until_ns=41,task_applicability='unverified')
            for arm in ('context','combined'):
                arrivals[KEY,tick,arm] = 22 if tick==20 else tick
        for timeline, hits in ((None,1),(obj,0)):
            old, new = [_side(s,KEY,(0,10,3,41),rows,arrivals,4,'live',timeline)
                        for s in ((0,25,'incident','q1',True),(25,41,'incident','q2',True))]
            result = _empty()
            _add(result,old,new,10)
            for arm in ('context','combined'):
                self.assertEqual(result[arm]['new_current'],1)
                self.assertEqual(result[arm]['confirmed'],hits)

    def test_export_is_counts_only(self):
        fixture = records.IncidentGateTests()
        self.addCleanup(fixture.doCleanups)
        trial = fixture.archive(setup.linked,profile=gate.OPERATION_PROFILE)
        report = trial.score()
        public = aggregate(report)
        self.assertEqual(records.owner(trial),public)
        self.assertEqual(public['operation_validation']['known_units'],7)
        self.assertEqual(public['operation_validation']['guaranteed_pairs'],{'q3':1,'q5':1})
        self.assertIn('common_support_units',public)
        self.assertIn('group_audit',public)
        for word in ('task_id','left','right','object','invocation','clock','approved_ns','case_ref'):
            self.assertNotIn(word,json.dumps(public))
        report['operation_validation']['per_phase']['q0']['units']='secret'
        with self.assertRaises(ValueError):
            aggregate(report)
