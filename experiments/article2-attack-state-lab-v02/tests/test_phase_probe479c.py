import unittest
from itertools import product

from phase_probe479c import Probe


class TestProbe(unittest.TestCase):
    def setUp(self):
        jump = {200:0,401:1,409:2,None:0}
        self.table = [{'A':(1,jump),'B':(m,jump)} for m in (1,32,1)]
        self.probe = Probe(self.table)

    def test_selects_rare_branch(self):
        s = self.probe.start('ask')
        self.assertEqual(s.begin('A'),1)
        s.finish(None)
        self.assertIsNone(s.question('A'))
        self.assertEqual(s.question('B'),401)
        self.assertEqual(s.begin('B',False),1)
        s.finish(None)
        self.assertEqual(s.begin('B'),33)

    def test_guardrails(self):
        s = self.probe.start('ask')
        with self.assertRaises(ValueError):
            s.finish(200)
        with self.assertRaises(ValueError):
            s.begin('B',True)
        s.begin('A')
        with self.assertRaises(ValueError):
            s.question('A')
        with self.assertRaises(ValueError):
            s.finish(599)
        s.finish(None)
        with self.assertRaises(ValueError):
            s.begin('B',1)
        with self.assertRaises(ValueError):
            self.probe.start('other')
        with self.assertRaises(ValueError):
            Probe([{'A':(1,{i:0 for i in range(4)})}])

    def test_exact_state_never_excluded(self):
        for mode,ops,codes in product(Probe.MODES,product('AB',repeat=4),
                                      product((200,401,409),repeat=4)):
            state = 0
            old = None
            cursor = self.probe.start(mode)
            for i,(op,code) in enumerate(zip(ops,codes)):
                ask = cursor.question(op)
                reply = None if ask is None or i==2 else old==ask
                mask = cursor.begin(op,reply)
                exact,links = self.table[state][op]
                self.assertEqual(mask & exact,exact)
                self.assertIn(state,cursor.states)
                state = links[code]
                cursor.finish(None if i!=2 else code)
                old = code


if __name__=='__main__':
    unittest.main()
