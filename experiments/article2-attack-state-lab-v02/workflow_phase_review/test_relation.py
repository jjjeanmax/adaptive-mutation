import unittest

from workflow_queue_lineage.method import CODES, MAX_AGE_NS
from workflow_queue_lineage.stream import PERIOD_NS
from .relation import ABSENT, ACTIVE, UNKNOWN, PHASES, Observation, Witness, interpret
from .stream import PhaseStream


KEY = ('entity','sid','epoch','scope','CLOCK_MONOTONIC/boot')


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.obs = Observation('sid','epoch')

    def receive(self, rev, stamp, items, *, complete=True):
        return self.obs.receive('sid','epoch',rev,stamp,stamp,items,complete=complete)

    def test_receipt_recovery_unknown_lineage_fresh_empty_and_gap(self):
        self.assertEqual(self.obs.snapshot_status(1),dict.fromkeys(CODES,UNKNOWN))
        proof = ['sid','epoch','A','a',3,2,1]
        self.receive(2,3,[('A','a',2,proof),('B','b',1,None)])
        self.assertEqual(self.obs.snapshot_status(4),{'A':ACTIVE,'B':UNKNOWN})
        self.receive(3,5,[])
        self.assertEqual(self.obs.snapshot_status(6),dict.fromkeys(CODES,ABSENT))
        self.assertEqual(self.obs.snapshot_status(6+MAX_AGE_NS),dict.fromkeys(CODES,UNKNOWN))

    def test_witnessed_three_and_other_birth_and_incomplete_snapshot(self):
        self.receive(1,1,[])
        self.obs.snapshot_status(2)
        self.receive(2,3,[('A','a',3,None),('B','b',2,None)])
        self.assertEqual(self.obs.snapshot_status(4),{'A':ACTIVE,'B':ABSENT})
        self.receive(3,5,[],complete=False)
        self.assertEqual(self.obs.snapshot_status(6),dict.fromkeys(CODES,UNKNOWN))

    def test_receipt_contradicting_observed_other_birth_cannot_confirm_target(self):
        self.receive(1,10,[])
        self.obs.snapshot_status(11)
        self.receive(2,20,[('A','j',2,None)])
        self.assertEqual(self.obs.snapshot_status(21)['A'],ABSENT)
        proof = ['sid','epoch','A','j',3,1,1]
        self.receive(3,30,[('A','j',1,proof)])
        self.assertEqual(self.obs.snapshot_status(31)['A'],UNKNOWN)
        self.assertEqual(self.obs.active_tokens['A'],set())

    def test_receipt_contradicting_observed_three_birth_cannot_confirm_target(self):
        self.receive(1,10,[])
        self.obs.snapshot_status(11)
        self.receive(2,20,[('A','j',3,None)])
        self.assertEqual(self.obs.snapshot_status(21)['A'],ACTIVE)
        proof = ['sid','epoch','A','j',4,19,2]
        self.receive(3,30,[('A','j',1,proof)])
        self.assertEqual(self.obs.snapshot_status(31)['A'],UNKNOWN)
        self.assertEqual(self.obs.active_tokens['A'],set())


class RelationTests(unittest.TestCase):
    def witness(self, kind, key=KEY, *, start=1, end=12, available=8, token=None):
        return Witness(key,kind,start,end,available,kind+str(key),work_token=token)

    def interpret(self, witnesses=(), *, work=(ACTIVE,ACTIVE), point=(1,1), snapshot=9):
        tokens = {code:{'t-'+code.lower()} if state==ACTIVE else set() for code,state in zip(CODES,work)}
        return interpret(KEY,10,dict(zip(CODES,point)),dict(zip(CODES,work)),witnesses,
                         snapshot_ns=snapshot,work_tokens=tokens)

    def test_same_observations_can_be_benign_incident_conflicting_or_ambiguous(self):
        benign = self.witness('benign_exclusive_task')
        incident = self.witness('incident_exclusive_task')
        for receipts,phases,reason in (
                ([],PHASES,'no_exclusive_task_context'),
                ([benign],('q0',),'independently_authorized_exclusive_task'),
                ([incident],PHASES[1:],'incident_task_mechanism_open'),
                ([benign,incident],PHASES,'conflicting_task_context')):
            with self.subTest(reason=reason):
                result = self.interpret(receipts)
                self.assertEqual(result['phases'],list(phases))
                self.assertEqual(result['reason'],reason)

    def test_binding_all_fields_availability_and_valid_time(self):
        w = 'benign_exclusive_task'
        for i in range(len(KEY)):
            foreign = list(KEY)
            foreign[i] += '2'
            self.assertEqual(self.interpret([self.witness(w,foreign)])['phases'],list(PHASES))
        for kwargs in ({'end':10},{'start':11},{'available':10},{'available':11}):
            self.assertEqual(self.interpret([self.witness(w,**kwargs)])['evidence_ids'],[])
        self.assertEqual(self.interpret([self.witness(w,start=10)])['phases'],['q0'])

    def test_inventory_and_registered_collection_require_mechanism_census_and_confirmed_work(self):
        incident = self.witness('incident_exclusive_task')
        closed = self.witness('mechanism_inventory_complete')
        inv = self.witness('post_compromise_inventory_scope',token='t-a')
        collection = self.witness('collection_object_in_goal_registry',token='t-b')
        for phase,mechanism,work in (('q3',inv,(ACTIVE,ABSENT)),('q5',collection,(ABSENT,ACTIVE))):
            with self.subTest(phase=phase):
                self.assertEqual(self.interpret([incident,closed,mechanism],work=work,point=(0,0))['phases'],[phase])
                self.assertEqual(self.interpret([incident,mechanism],work=work)['phases'],list(PHASES[1:]))
                for missing in (UNKNOWN,ABSENT):
                    result = self.interpret([incident,closed,mechanism],work=(missing,missing))
                    self.assertEqual(result['phases'],list(PHASES[1:]))
                    self.assertEqual(result['reason'],'mechanism_or_work_evidence_incomplete')
        self.assertEqual(self.interpret([incident,closed,inv,collection])['phases'],['q3','q5'])
        self.assertEqual(self.interpret([closed,inv,collection])['phases'],list(PHASES))

    def test_active_parallel_task_cannot_supply_a_different_requests_witness(self):
        common = [self.witness('incident_exclusive_task'),self.witness('mechanism_inventory_complete')]
        for kind,other,phase in (('post_compromise_inventory_scope','t-b','q3'),
                                 ('collection_object_in_goal_registry','t-a','q5')):
            for token in (None,other,'same-code-new-request'):
                with self.subTest(phase=phase,token=token):
                    proof = self.witness(kind,token=token)
                    result = self.interpret([*common,proof])
                    self.assertEqual(result['phases'],list(PHASES[1:]))

    def test_snapshot_must_overlap_valid_time_of_the_work_token_witness(self):
        common = [self.witness('incident_exclusive_task'),self.witness('mechanism_inventory_complete')]
        for kind,token,phase in (('post_compromise_inventory_scope','t-a','q3'),
                                 ('collection_object_in_goal_registry','t-b','q5')):
            proof = self.witness(kind,start=8,token=token)
            self.assertEqual(self.interpret([*common,proof],snapshot=8)['phases'],[phase])
            self.assertEqual(self.interpret([*common,proof],snapshot=7)['phases'],list(PHASES[1:]))
            self.assertEqual(self.interpret([*common,proof],snapshot=11)['phases'],list(PHASES[1:]))

    def test_scoped_nonqueue_mechanisms_do_not_require_a_queue_snapshot(self):
        common = [self.witness('incident_exclusive_task'),self.witness('mechanism_inventory_complete')]
        for kind,phase in (('external_surface_inventory','q1'),('access_attempt_recorded','q2'),
                           ('cross_zone_session_verified','q4')):
            result = self.interpret([*common,self.witness(kind)],snapshot=None,work=(UNKNOWN,UNKNOWN))
            self.assertEqual(result['phases'],[phase])


class PhaseStreamTests(unittest.TestCase):
    def test_periodic_output_survives_gap_and_witness_ingress_cannot_backdate(self):
        rows = []
        stream = PhaseStream(*KEY[:4],'boot',0,rows.append)
        def enqueue(kind,t,**overrides):
            event = {'type':'witness','binding':stream.binding,'task_binding':KEY,'kind':kind,
                     'start_ns':0,'end_ns':PERIOD_NS*5,'evidence_id':kind,**overrides}
            return stream.ingest(event,t)
        snap = {'type':'snapshot','binding':stream.binding,'source_ns':1,'revision':1,'complete':True,
                'items':[['A','a',3,['sid','epoch','A','a',3,1,1]]]}
        self.assertEqual(stream.ingest(snap,2),'queued')
        self.assertEqual(enqueue('post_compromise_inventory_scope',3,work_token='a'),'queued')
        self.assertEqual(enqueue('post_compromise_inventory_scope',3,work_token='a'),'duplicate_witness')
        self.assertEqual(enqueue('mechanism_inventory_complete',3),'queued')
        self.assertEqual(enqueue('incident_exclusive_task',4,task_binding=[*KEY[:3],'other',KEY[4]]),
                         'foreign_binding')
        self.assertEqual(enqueue('incident_exclusive_task',PERIOD_NS),'queued')
        self.assertEqual(rows[0]['phases'],list(PHASES))
        self.assertEqual(rows[0]['work_at_snapshot'],{'A':ACTIVE,'B':ABSENT})
        stream.advance(3*PERIOD_NS)
        self.assertEqual([r['tick_ns'] for r in rows],[PERIOD_NS,2*PERIOD_NS,3*PERIOD_NS])
        for row in rows[1:]:
            self.assertEqual(row['work_at_snapshot'],dict.fromkeys(CODES,UNKNOWN))
            self.assertEqual(row['phases'],list(PHASES[1:]))
            self.assertIsNone(row['snapshot_ns'])
            self.assertEqual(set(row['point']),set(CODES))
        snap.update(source_ns=4*PERIOD_NS-2)
        self.assertEqual(stream.ingest(snap,4*PERIOD_NS-1),'queued')
        stream.advance(4*PERIOD_NS)
        self.assertEqual(rows[-1]['phases'],['q3'])
        stream.advance(5*PERIOD_NS)
        self.assertEqual(rows[-1]['phases'],list(PHASES))
        self.assertEqual(rows[-1]['evidence_ids'],[])


if __name__ == '__main__':
    unittest.main()
