import unittest
from hashlib import sha256

from workflow_phase_review.relation import PHASES
from workflow_phase_controlled.design import canonical
from .observer import Observer
from .score import discrete_bound, independent_phase
from .study import ARMS, schedule


class Fixture(unittest.TestCase):
    def setUp(self):
        self.meta = dict(sid='s',parent_task='p',epoch='e',scope='bookings/p',clock_domain='t')
        self.base = dict(sid='s',parent_task='p',child='c')

    def new(self, arm, facility='restricted'):
        observer = Observer(self.meta, arm, 18)
        observer.ingest(dict(self.base, kind='enroll', source_ns=2, available_ns=4,
                             expiry_ns=500, facility=facility))
        return observer

    def snapshot(self, code, **changes):
        return dict(dict(self.base,kind='snapshot', source_ns=9,available_ns=11,revision=1,
                         items=[[code,'c',3,['s','e',code,'c',3,8,1]]]),**changes)

    def test_primary_includes_routine_when_physical_trace_is_shared(self):
        for code, expected in [('A',['q0','q3']),('B',['q0','q5'])]:
            obs = self.new(ARMS[0])
            obs.ingest(self.snapshot(code))
            self.assertEqual(obs.decide(11)['phases'], ['q0','q3','q5'])
            self.assertEqual(obs.decide(12)['phases'], expected)
            self.assertEqual(obs.decide(30)['phases'], ['q0','q3','q5'])

    def test_paired_arms_and_deliberately_unjustified_purpose(self):
        for arm, expected in [(ARMS[1],['q0','q3','q5']), (ARMS[2],['q0','q1','q3']), (ARMS[3],['q3'])]:
            obs = self.new(arm)
            obs.ingest(self.snapshot('A'))
            self.assertEqual(obs.decide(12)['phases'],expected)
        obs = self.new(ARMS[3], 'general')
        obs.ingest(self.snapshot('B'))
        self.assertEqual(obs.decide(12)['phases'], ['q0'])

    def test_missing_child_and_completion_preserve_uncertainty(self):
        obs = self.new(ARMS[0])
        self.assertEqual(obs.decide(5)['phases'], ['q0','q3','q5'])
        obs.ingest(self.snapshot('A',items=[]))
        self.assertEqual(obs.decide(12)['phases'], ['q0','q3','q5'])
        obs.ingest(dict(self.base,kind='finish',source_ns=13,available_ns=14))
        self.assertEqual(obs.decide(15)['phases'],list(PHASES))
        obs.ingest(dict(self.base,kind='enroll',child='d',source_ns=16,available_ns=17,
                        facility='general',expiry_ns=500))
        self.assertEqual(obs.decide(18)['child'],'d')
        with self.assertRaises(ValueError):
            obs.ingest(self.snapshot('A',source_ns=17,available_ns=19))

    def test_private_receipt_requires_verified_readback(self):
        receipt = dict(sid='s',parent_task='p',child='c',parts=['base','next','last'])
        base = dict(private_purpose='rehearsal',private_destination='exercise-worksheet',
                    resource='sample',child='c',parts=receipt['parts'],
                    receipt_sha256=sha256(canonical(receipt)).hexdigest())
        self.assertEqual(independent_phase(base,{'exercise-worksheet':[receipt]}),'q5')
        with self.assertRaises(ValueError):
            independent_phase(base,{'exercise-worksheet':[]})
        with self.assertRaises(ValueError):
            independent_phase(dict(base,receipt_sha256='wrong'),{'exercise-worksheet':[receipt]})

    def test_schedule_and_discrete_bound(self):
        rows = schedule()
        self.assertEqual(len(rows),24)
        self.assertEqual(set(rows.count(row) for row in rows),{3})
        sample = [('restricted',1,'shelf','q0'),('restricted',1,'shelf','q3')]
        self.assertEqual(discrete_bound(sample)['middle_with_facility']['maximum_correct'],1)
        self.assertEqual(discrete_bound(sample)['middle_with_facility']['total'],2)


if __name__ == '__main__':
    unittest.main()
