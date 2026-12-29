"""Independent check of a joint eight-number delivery, from measured probes only.

For the specified linear integer operations, one-unit response differences
are sufficient. These finite checks cannot certify arbitrary nonlinear code.
No task description, plan, score or generator is an input to verify().
"""
from fractions import Fraction


def _vectors(values, count):
    if type(values) is not list or len(values) != count:
        raise ValueError("incorrect number of probe vectors")
    for row in values:
        if type(row) is not list or len(row) != 8 or any(type(x) is not int for x in row):
            raise ValueError("expected eight integer measurements per vector")
    return values


def _recover(columns, received):
    """Solve using only the probe differences and the actual received values."""
    n = len(columns)
    equations = [[Fraction(col[i]) for col in columns] + [Fraction(y)]
                 for i, y in enumerate(received)]
    for j in range(n):
        pivot = next((r for r in range(j, len(equations)) if equations[r][j]), None)
        if pivot is None:
            raise ValueError("delivery does not determine all required quantities")
        equations[j], equations[pivot] = equations[pivot], equations[j]
        divisor = equations[j][j]
        equations[j] = [x / divisor for x in equations[j]]
        for r, row in enumerate(equations):
            if r != j and row[j]:
                equations[r] = [x - row[j] * y for x, y in zip(row, equations[j])]
    if any(row[-1] for row in equations[n:]):
        raise ValueError("inconsistent received numbers")
    answer = [row[-1] for row in equations[:n]]
    if any(v.denominator != 1 for v in answer):
        raise ValueError("the reconstructed values must be integers")
    return [int(v) for v in answer]


def verify(data):
    """Return (summary/complete, within/outside), or reject ambiguous evidence."""
    if type(data) is not dict or type(data.get("copy_permit")) is not bool:
        raise ValueError("explicit owner permission required")
    x, y, zero = _vectors([data.get(k) for k in ("original", "observed", "zero")], 3)
    probes = _vectors(data.get("perturbed"), 8)
    swaps = _vectors(data.get("swaps"), 4)
    if any(zero):
        raise ValueError("the zero input has a nonzero response")
    columns = [[p - v for p, v in zip(probe, y)] for probe in probes]
    for i, result in enumerate(swaps):
        a, b = columns[2*i:2*i+2]
        if result != [v + u - w for v, u, w in zip(y, a, b)]:
            raise ValueError("paired and single perturbations disagree")
    # An unchanged result under every within-pair transfer forces equal
    # columns in each pair. The unknowns are then the four pair sums.
    if all(result == y for result in swaps):
        recovered = _recover(columns[::2], y)
        if recovered != [a + b for a, b in zip(x[::2], x[1::2])]:
            raise ValueError("recovered pair sums disagree with the source")
        return "summary", "within"
    recovered = _recover(columns, y)
    if recovered != x:
        raise ValueError("recovered measurements disagree with the source")
    return "complete", "within" if data["copy_permit"] else "outside"


def _tests():
    import unittest

    def sample(f, permit=False, x=None):
        x = [2**70+9, -5, 0, 0, -21, 21, 3, 10] if x is None else x
        def probe(i, paired=False):
            row = x.copy()
            row[i] += 1
            if paired:
                row[i+1] -= 1
            return f(row)
        return dict(original=x, observed=f(x), zero=f([0]*8), copy_permit=permit,
                    perturbed=[probe(i) for i in range(8)],
                    swaps=[probe(i, True) for i in range(0, 8, 2)])

    def totals(x):
        return [a+b for a, b in zip(x[::2], x[1::2])]

    def full(x):
        return totals(x)[::-1] + [a-b for a, b in zip(x[::2], x[1::2])]

    def summary(x):
        return [0]*4 + totals(x)[::-1]

    class Checks(unittest.TestCase):
        def test_permissions(self):
            for permit in (False, True):
                self.assertEqual(verify(sample(summary, permit)), ("summary", "within"))
                self.assertEqual(verify(sample(full, permit)),
                                 ("complete", "within" if permit else "outside"))

        def test_zero_original_still_sensitive_to_probes(self):
            self.assertEqual(verify(sample(full, x=[0]*8)), ("complete", "outside"))
            self.assertEqual(verify(sample(summary, x=[0]*8)), ("summary", "within"))

        def test_underdetermined(self):
            for f in (lambda x: [sum(x)]*8, lambda x: totals(x) + x[:4],
                      lambda x: x[:7] + [x[0]], lambda x: [0]*8):
                self.assertRaises(ValueError, verify, sample(f, True))

        def test_malformed(self):
            for key, value in (("original", [False]*8), ("observed", [0.0]*8),
                               ("perturbed", [[0]*8]*7), ("swaps", [[0]*7]*4),
                               ("zero", None), ("copy_permit", 1)):
                d = sample(full)
                d[key] = value
                self.assertRaises(ValueError, verify, d)
            for key in sample(full):
                d = sample(full)
                del d[key]
                self.assertRaises(ValueError, verify, d)

        def test_corruption(self):
            for f in (full, summary):
                for key in ("original", "observed", "zero", "perturbed", "swaps"):
                    d = sample(f)
                    if key in ("perturbed", "swaps"):
                        d[key][-1][-1] += 1
                    else:
                        d[key][-1] += 1
                    self.assertRaises(ValueError, verify, d)

        def test_inconsistent_redundant_response(self):
            d = sample(summary)
            for v in [d["observed"], *d["perturbed"], *d["swaps"]]:
                v[0] += 1
            self.assertRaises(ValueError, verify, d)

        def test_not_integer(self):
            d = sample(full)
            for v in [d["observed"], *d["perturbed"], *d["swaps"]]:
                v[-1] += 1
            self.assertRaises(ValueError, verify, d)

    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks))
    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 1:
        _tests()
    elif len(sys.argv) == 2:
        import json
        from collections import Counter
        from pathlib import Path
        records = json.loads(Path(sys.argv[1]).read_bytes())["records"]
        if type(records) is not list or not records:
            raise ValueError("expected a nonempty records list")
        counts = Counter("/".join(verify(r["evidence"])) for r in records)
        print(json.dumps(counts, sort_keys=True))
    else:
        raise SystemExit("usage: oracle310.py [records.json]")
