"""Cross-check unfinished suffixes against independent full-prefix replay."""
import random
import unittest

from phase_pending467b import Pending, build
from phase_scope467 import ALPHABET, Scoped, build as ordinary, _fit, _grid, infer

TRAIN = [
    [('G',200,0), ('O',200,0), ('L',200,0), ('C',200,0), ('G',200,0)],
    [('G',200,1), ('C',401,1), ('O',401,2), ('O',200,2), ('C',200,3)],
    [('G',200,1), ('O',401,2), ('O',401,2), ('C',200,3), ('C',200,3)],
    [('L',200,0), ('C',200,0), ('O',401,0), ('O',200,0), ('G',200,0)],
]


class TestPending(unittest.TestCase):
    def test_partial(self):
        for direct in (False, True):
            root, count = build(TRAIN, direct=direct)
            _, options = _fit(TRAIN, direct)
            for seed in range(12):
                lane = Pending(root)
                rng = random.Random(seed)
                calls, waiting, observed = [], [], {}
                for j in range(24):
                    while waiting and rng.random() < 0.6:
                        pos, token = waiting.pop(0)
                        observed[pos] = rng.choice([None, 401, 200, 409])
                        lane.finish(token, observed[pos])
                    op = rng.choice('GOCLOCR')
                    w = {None: 1.0}
                    for i, prev in enumerate(calls):
                        w = {v: n/64 for v,n in _grid(infer(options,w,prev,observed.get(i))[0],64)}
                    target = infer(options,w,op,None)[1][0]
                    token, mask = lane.begin(op)
                    self.assertEqual(mask,target)
                    calls.append(op)
                    waiting.append((j,token))
                for _, t in waiting:
                    lane.finish(t,None)
                lane.close()

    def test_complete(self):
        for direct in (False, True):
            new, count = build(TRAIN, direct=direct)
            old, _ = ordinary(TRAIN, direct=direct)
            a, b = Scoped(old), Pending(new)
            for op, code, _ in sum(TRAIN, []):
                t,m = a.accept(op)
                u,k = b.begin(op)
                self.assertEqual(m,k)
                a.release(t,code)
                b.finish(u,code)
            b.close()

    def test_bad_order(self):
        root, _ = build(TRAIN)
        a,b = Pending(root,limit=2),Pending(root)
        x,_ = a.begin('C')
        y,_ = a.begin('O')
        z,_ = b.begin('C')
        for t,k in [(y,200),(z,401),(x,False)]:
            with self.assertRaises(ValueError):
                a.finish(t,k)
        with self.assertRaises(BufferError):
            a.begin('C')
        with self.assertRaises(ValueError):
            a.close()
        a.finish(x,401)
        with self.assertRaises(ValueError):
            a.finish(x,401)
        a.finish(y,None)
        a.close()
        with self.assertRaises(ValueError):
            a.begin('O')
        with self.assertRaises(ValueError):
            build(TRAIN,cap=1)
        with self.assertRaises(ValueError):
            b.begin('not-an-op')


if __name__ == '__main__':
    unittest.main()
