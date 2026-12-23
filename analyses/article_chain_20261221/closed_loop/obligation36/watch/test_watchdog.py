import unittest

from watchdog import AGE, METHODS, score, usable, wire
from workflow_phase_review.test_task_redemption import case, KEY


class KernelEvidence(unittest.TestCase):
    def setUp(self):
        self.row = case(3)
        self.row['order']['end'] = AGE
        self.length = len(wire(['tx','u',['match','key']]))
        self.w = dict(key=KEY, ticket='u', changed=['Y'], sizes={'Y':self.length,'X':0},
                      armed=5, seen=8)
        self.row['witness'] = self.w

    def answers(self):
        return score(KEY, self.row, 0, 10, exercise=True)

    def test_external(self):
        self.assertEqual(score(KEY,self.row,0,10), {m:['q0','q3'] for m in METHODS})

    def test_common_registration_error(self):
        self.row['use']['cell'] = 'X'
        self.row['roster'] = {'a':'Y','b':'X'}
        self.assertEqual(self.answers()['both'], ['q3'])
        self.assertEqual(self.answers()['agreed'], ['q0'])
        self.w['changed'] = []
        self.assertEqual(self.answers()['both'], ['q0','q3'])

    def test_duplicate_size_and_lost_right_event(self):
        self.w['changed'] = ['X']
        self.w['sizes']['X'] = self.length
        self.assertEqual(self.answers()['event'], ['q0'])
        self.assertEqual(self.answers()['both'], ['q0','q3'])

    def test_noise(self):
        self.w['changed'] = ['X','Y']
        self.w['sizes']['X'] = 1
        self.row['use'] = None
        self.assertEqual(self.answers()['event'], ['q0','q3'])
        self.assertEqual(self.answers()['both'], ['q3'])

    def test_fallback(self):
        self.w['changed'] = []
        self.assertEqual(self.answers()['both'], ['q3'])
        self.row['use'] = None
        self.assertEqual(self.answers()['both'], ['q0','q3'])

    def test_binding_and_time(self):
        for field,bad in [('key',KEY[:-1]+['2']),('ticket','v'),('seen',10),('armed',4),
                          ('changed',['X','X']),('sizes',{'X':True,'Y':self.length})]:
            with self.subTest(field=field):
                self.row['witness'] = dict(self.w, **{field:bad})
                self.assertEqual(self.answers()['both'], ['q0','q3'])

    def test_boundary(self):
        packet = dict(key=KEY,tick=10,issued=12,answers=self.answers())
        self.assertEqual(usable(packet, KEY, 0, AGE-1)['both'], ['q3'])
        self.assertEqual(len(usable(packet, KEY, 0, AGE)['both']), 6)
