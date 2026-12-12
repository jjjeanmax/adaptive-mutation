import unittest

from workflow_queue_admission_fit.stream import HERE, load_model
from workflow_queue_lineage.method import MAX_AGE_NS
from workflow_queue_lineage.stream import PERIOD_NS
from .receipt_audit import fixture
from .receipts import VERSION
from .relation import ABSENT, ACTIVE, UNKNOWN, Observation
from .stream import PhaseStream


class SharedReceiptTests(unittest.TestCase):
    def test_two_frozen_methods_exhibit_different_missing_and_replacement_behavior(self):
        frozen = load_model(HERE)
        for code in ('A','B'):
            for kind,rule,learned in (('missing_then_return',1,0),('replace_other_with_target',0,1),
                                      ('replace_target_with_other',0,0),('changed_stamp',0,1)):
                with self.subTest(code=code,kind=kind):
                    rows = fixture(kind,code,frozen)
                    self.assertEqual((rows[1]['rule'],rows[1]['learned']), (rule,learned))
                    self.assertEqual([r['work'] for r in rows[1:3]], [UNKNOWN,UNKNOWN])
                    self.assertEqual(rows[3]['work'], ACTIVE if kind=='missing_then_return' else UNKNOWN)

    def test_identical_revisions_cannot_hide_mutation_and_air_gap_does_not_clear_conflict(self):
        obs = Observation('sid','epoch')
        def packet(rev,stamp,items):
            self.assertEqual(obs.receive('sid','epoch',rev,stamp,stamp,items),'queued')
            return obs.snapshot_status(stamp+1)['A']
        good = ['sid','epoch','A','j',3,1,1]
        other = [*good[:4],2,1,1]
        self.assertEqual(packet(3,10,[['A','j',2,good]]), ACTIVE)
        self.assertEqual(packet(3,20,[['A','j',2,other]]), UNKNOWN)
        self.assertEqual(obs.receipt_state['j'],'conflicting_receipt')
        self.assertEqual(obs.snapshot_status(30+MAX_AGE_NS)['A'], UNKNOWN)
        self.assertEqual(packet(7,40+MAX_AGE_NS,[['A','j',1,good]]),UNKNOWN)
        self.assertEqual(packet(8,50+MAX_AGE_NS,[]),ABSENT)
        self.assertEqual(obs.receipt_history,{})

    def test_late_receipt_same_depth_wrong_birth_revision_and_clock(self):
        for proof in (['sid','epoch','A','j',3,10,1], ['sid','epoch','A','j',3,30,2]):
            with self.subTest(proof=proof):
                obs = Observation('sid','epoch')
                for rev,stamp,items in ((1,10,[]),(2,20,[['A','j',3,None]]),(3,30,[['A','j',2,proof]])):
                    obs.receive('sid','epoch',rev,stamp,stamp,items)
                    work = obs.snapshot_status(stamp+1)
                self.assertEqual(work['A'],UNKNOWN)
                self.assertEqual(obs.receipt_state['j'],'contradicts_observed_birth')
                self.assertFalse(obs.active_tokens['A'])

    def test_repeated_poll_obsolete_revision_and_mixed_tokens_do_not_cross_contaminate(self):
        obs = Observation('sid','epoch')
        items = [['A',j,2,['sid','epoch','A',j,3,1,1]] for j in ('x','y')]
        for rev,stamp,ing,rows in ((3,10,10,items),(3,20,20,[items[0],['A','y',2,None]]),
                                   (2,1,25,[['A','x',2,None]])):
            obs.receive('sid','epoch',rev,stamp,ing,rows)
            work = obs.snapshot_status(ing+1)
        self.assertEqual(work['A'],ACTIVE)
        self.assertEqual(obs.active_tokens['A'], {'x'})
        self.assertEqual(obs.receipt_state, {'x':'verified','y':'missing_after_verified'})

    def test_unavailable_first_receipt_can_be_supplied_later_if_consistent(self):
        obs = Observation('sid','epoch')
        obs.receive('sid','epoch',6,10,10,[['B','j',2,None]])
        self.assertEqual(obs.snapshot_status(11)['B'],UNKNOWN)
        obs.receive('sid','epoch',7,20,20,[['B','j',1,['sid','epoch','B','j',3,1,3]]])
        self.assertEqual(obs.snapshot_status(21)['B'],ACTIVE)

    def test_source_reason_propagates_through_real_phase_stream_and_blocks_phase_narrowing(self):
        rows = []
        stream = PhaseStream('entity','sid','epoch','local','boot',0,rows.append)
        for kind in ('incident_exclusive_task','mechanism_inventory_complete','post_compromise_inventory_scope'):
            event = {'type':'witness','binding':stream.binding,'task_binding':stream.key,'kind':kind,
                     'start_ns':0,'end_ns':PERIOD_NS*5,'evidence_id':kind}
            if kind=='post_compromise_inventory_scope':
                event['work_token']='j'
            self.assertEqual(stream.ingest(event,1),'queued')
        proof = ['sid','epoch','A','j',3,1,1]
        for i,p in enumerate((proof,None,proof)):
            t = (i+1)*PERIOD_NS
            stream.ingest({'type':'snapshot','binding':stream.binding,'source_ns':t-2,'revision':i+10,
                           'complete':True,'items':[['A','j',2,p]]},t-1)
            stream.advance(t)
        self.assertEqual([r['phases'] for r in rows],[['q3'],['q1','q2','q3','q4','q5'],['q3']])
        self.assertEqual(rows[1]['admission_integrity'],
                         {'version':VERSION,'census':'fresh','by_code':{'A':{'missing_after_verified':1},'B':{}}})


if __name__ == '__main__':
    unittest.main()
