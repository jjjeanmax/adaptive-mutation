"""Cases built independently, no imports from the trial runner or detector."""
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_use124 as v


def examples():
    sums = {4: {1: 165537, 4: 372900, 16: 3410032},
            256: {1: 692774510, 4: 2747145827, 16: 11097445012}}
    design = product(sums, (1, 4, 16), (1, 2), (0, 1), product((0, 3, 5), repeat=4))
    for sid, (n, w, r, shared, roles) in enumerate(design):
        for i, q in enumerate(roles):
            seq = 1 + i % 2
            reads = ([0]*15 + [r]) if w == 1 else [r]*w + [0]*(16-w)
            out = [sums[n][w]] * r
            same = {1: [0], 4: [0, 3], 16: [0, 3, 5]}[w]
            reused = shared and q in same
            if q:
                extra = 4 if q == 3 else 16
                out.append(sums[n][extra])
                if not reused:
                    for j in range(extra):
                        reads[j] += 1
            yield dict(id=[str(sid), 'ab'[i // 2], seq, str(4*sid+i)], n=n, w=w, r=r,
                       shared=shared, q=q, reads=reads, out=out,
                       t=[seq*10 + t for t in (0, 2, 5, 6, 4)],
                       phases=same if not q or reused else [q], union=same if q in same else [q])


class VerifyUse(unittest.TestCase):
    def test_grid(self):
        data = list(examples())
        self.assertEqual(v.verify(reversed(data)), dict(sessions=1944, calls=7776, answers=15552))
        with self.assertRaisesRegex(ValueError, 'factorial'):
            v.verify(data[:-4])

    def test_invalid_records(self):
        for key, value in [('shared', True), ('id', ['one', 'a', True, 'two']),
                           ('q', 1), ('reads', [0]*16), ('out', [165537.0]), ('out', [0]),
                           ('t', [10, 12, 14, 13, 16]), ('t', [10, 12, 15, 16, 11]),
                           ('phases', [False]), ('union', [0, 3]), ('extra', 0)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                v.validate(dict(next(examples()), **{key: value}))
        with self.assertRaisesRegex(ValueError, 'duplicate JSON field'):
            v.unique([('q', 0), ('q', 3)])

    def test_no_truth_in_reused_reads(self):
        row = next(x for x in examples() if x['shared'] == 1 and x['w'] == 16 and x['q'] == 5)
        with self.assertRaisesRegex(ValueError, 'phases mismatch'):
            v.validate(dict(row, phases=[5]))

    def test_expiry(self):
        row = next(examples())
        row['t'][3] = row['t'][1] + 250_000_000
        with self.assertRaisesRegex(ValueError, 'phases mismatch'):
            v.validate(row)
        row['phases'] = list(range(6))
        with self.assertRaisesRegex(ValueError, 'union mismatch'):
            v.validate(row)
        row['union'] = list(range(6))
        v.validate(row)
        row['t'][3] -= 1
        with self.assertRaises(ValueError):
            v.validate(row)

    def test_session(self):
        source = examples()
        a, b, c, d = (next(source) for _ in range(4))
        with self.assertRaisesRegex(ValueError, 'duplicate call'):
            v.verify([a, a])
        with self.assertRaisesRegex(ValueError, 'session conflict'):
            v.verify([a, dict(a, id=['0', 'a', 1, 'other'])])
        with self.assertRaisesRegex(ValueError, 'incomplete session'):
            v.verify([a, b, c])
        with self.assertRaisesRegex(ValueError, 'task order'):
            v.verify([a, dict(b, t=a['t']), c, d])


if __name__ == '__main__':
    unittest.main()
