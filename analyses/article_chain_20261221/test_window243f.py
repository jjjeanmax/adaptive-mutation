"""Only an additional read on an earlier miss may use the remaining interval."""
import json
from types import SimpleNamespace
import unittest
import window243f as w


class Window(unittest.TestCase):
    def test_deadlines(self):
        def calc(pub=2,ready=3,used=5,limit=6,done=8):
            return w.window(SimpleNamespace(published=pub),
                            SimpleNamespace(ready=ready,used=used,done=done),limit)
        self.assertTrue(calc())
        self.assertTrue(calc(pub=4))
        self.assertFalse(calc(ready=5))
        self.assertFalse(calc(pub=5))
        self.assertFalse(calc(limit=3))
        self.assertFalse(calc(done=w.s.g.LIMIT))

    def test_bound(self):
        data = json.loads(w.OUT.read_bytes())
        self.assertEqual(data['latency'],w.h.old.a.c.digest(w.p.OUT))
        self.assertTrue(data['fixed_clocks'])
        rows = data['summaries']
        self.assertEqual(len(rows),8)
        prior = json.loads(w.s.OUT.read_bytes())
        for key,z in rows.items():
            phases = prior['totals'][key]['phases']
            need = sum(next(i for i in range(t['n']+1) if i*5>=4*t['n']) for t in phases)
            self.assertEqual(need,z['necessary'])
            self.assertEqual(z['observed'],sum(t['strict'] for t in phases))
            self.assertLessEqual(z['room'],z['miss'])
            self.assertLess(z['ceiling'],need)
            self.assertEqual(z['room']+z['observed'],z['ceiling'])
        self.assertEqual(rows['clean/65536/0/single']['room'],209)


if __name__=='__main__':
    unittest.main()
