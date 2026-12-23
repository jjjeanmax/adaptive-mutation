from unittest import TestCase

from live import AGE, METHODS, calculate, decide, apply, PHASES
from workflow_phase_review.test_task_bound_writes import build, swap


def example():
    row = build()
    row['live'] = dict(grants=[['other_tx','C','D'],['tx','A','B']],
                       writes=[['b','B'],['a','A'],['v','D'],['u','C']], armed=3,seen=7)
    return row


class Objects(TestCase):
    def test_primary(self):
        data = example()
        self.assertEqual(decide(data,0,10)[0]['answers']['direct'],['q3'])
        for source in ('dispatch','descriptor','header'):
            swap(data,source)
        answer = decide(data,0,10)[0]['answers']
        self.assertEqual(answer['direct'],['q3'])
        self.assertEqual(answer['joint'],['q0'])
        self.assertEqual(answer['cross'],['q0','q3'])

    def test_open(self):
        self.assertEqual(calculate(example(),0,10)[0]['answers'],{m:['q0','q3'] for m in METHODS})

    def test_lost_and_reused(self):
        data = example()
        data['live']['writes'].pop()
        self.assertEqual(decide(data,0,10)[0]['answers']['direct'],['q0','q3'])
        data['live']['writes'].append(['u','B'])
        self.assertEqual(decide(data,0,10)[0]['answers']['direct'],['q0','q3'])

    def test_swapped_sibling(self):
        data = example()
        data['live']['writes'][0][1] = 'D'
        data['live']['writes'][2][1] = 'B'
        self.assertEqual(decide(data,0,10)[0]['answers']['direct'],['q0','q3'])

    def test_faulty_grant(self):
        data = example()
        data['live']['grants'][1][1:] = ['B','A']
        self.assertEqual(decide(data,0,10)[0]['answers']['direct'],['q0'])
        self.assertEqual(decide(data,0,10)[0]['answers']['cross'],['q0','q3'])
        data['rows'][0]['order']['assigned']='Y'
        self.assertEqual(decide(data,0,10)[0]['answers']['cross'],['q0'])

    def test_expired(self):
        data = example()
        for f,t in [('armed',4),('seen',10),('seen',3)]:
            data['live'] = dict(example()['live'],**{f:t})
            self.assertEqual(decide(data,0,10)[0]['answers']['direct'],['q0','q3'])
        packet = dict(results=decide(example(),0,10),tick=10,issued=12)
        key = packet['results'][0]['key']
        self.assertEqual(apply(packet,key,0,AGE-1)['direct'],['q3'])
        self.assertEqual(apply(packet,key,0,AGE)['direct'],list(PHASES))
