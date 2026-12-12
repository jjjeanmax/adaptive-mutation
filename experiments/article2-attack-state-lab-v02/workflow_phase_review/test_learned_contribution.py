import unittest

from .learned_contribution import LOGITS, counterfactual_heads
from .relation import PHASES
from .stream import PERIOD_NS, PhaseStream


def example(code, phase, logits, *, linked=True):
    rows = []
    stream = PhaseStream('entity','sid','epoch','scope','fixture-boot',0,rows.append)
    if logits is not None:
        counterfactual_heads(stream,logits)
    if phase not in ('q3','q5'):
        raise ValueError('unknown queue mechanism')
    mechanism = {'q3':'post_compromise_inventory_scope','q5':'collection_object_in_goal_registry'}[phase]
    admitted = stream.ingest({'type':'snapshot', 'binding':stream.binding, 'revision':1,'complete':True,
                              'source_ns':1,'items':[[code,'observed-request',3,
                                                       ['sid','epoch',code,'observed-request',3,1,1]]]},2)
    if admitted!='queued':
        raise ValueError('test snapshot refused')
    for kind in ('incident_exclusive_task','mechanism_inventory_complete',mechanism):
        evidence = {'type':'witness','binding':stream.binding,'task_binding':stream.key,
                    'evidence_id':kind,'kind':kind,'start_ns':0,'end_ns':3*PERIOD_NS}
        if kind==mechanism:
            evidence['work_token'] = 'observed-request' if linked else 'other-request'
        if stream.ingest(evidence,3)!='queued':
            raise ValueError('test witness refused')
    stream.advance(PERIOD_NS)
    return rows[0]


class LearnedPhaseDependencyTests(unittest.TestCase):
    def test_all_binary_points_and_probability_strengths_preserve_nontrivial_singletons(self):
        for code,phase in (('A','q3'),('B','q5')):
            base = example(code,phase,None)
            self.assertEqual(base['phases'],[phase])
            self.assertEqual(base['context_only_phases'],list(PHASES[1:]))
            rows = {name:example(code,phase,logits) for name,logits in LOGITS.items()}
            for name,row in rows.items():
                with self.subTest(phase=phase,arm=name):
                    self.assertEqual(list(row['point'].values()),[int(z>0) for z in LOGITS[name]])
                    self.assertNotEqual(base['work_probability'],row['work_probability'])
                    self.assertEqual((row['phases'],row['context_only_phases'],row['reason']),
                                     (base['phases'],base['context_only_phases'],base['reason']))
            for one,other in (('01','01_more_confident'),('10','10_less_confident')):
                self.assertEqual(rows[one]['point'],rows[other]['point'])
                self.assertNotEqual(rows[one]['work_probability'],rows[other]['work_probability'])

    def test_lost_request_link_expands_both_phase_sets_with_identical_learned_outputs(self):
        for code,phase in (('A','q3'),('B','q5')):
            linked = example(code,phase,None)
            unlinked = example(code,phase,None,linked=False)
            for key in ('point','work_probability','work_at_snapshot','work_basis','evidence_ids','tick_ns'):
                self.assertEqual(linked[key],unlinked[key],key)
            self.assertEqual(linked['phases'],[phase])
            self.assertEqual(unlinked['phases'],list(PHASES[1:]))
            self.assertNotEqual(linked['reason'],unlinked['reason'])


if __name__ == '__main__':
    unittest.main()
