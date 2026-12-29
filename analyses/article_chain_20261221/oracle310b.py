"""Audit one computed delivery at a time, independently of the 310B dispatcher.

In the stated linear model, a single pair sum is unchanged by a (+1,-1)
transfer. For a difference, that transfer changes it by two units. Neither
the received values alone nor a task name determines the kind of delivery.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from oracle310 import _recover, _vectors


def verify(data):
    """Classify a joint packet, not its persistence or the recipient's intent."""
    if type(data) is not dict or type(data.get("copy_permit")) is not bool:
        raise ValueError("missing or non-boolean permission")
    x, y, zero = _vectors([data.get(k) for k in ("original", "observed", "zero")], 3)
    probes = _vectors(data.get("perturbed"), 8)
    swaps = _vectors(data.get("swaps"), 4)
    if any(zero):
        raise ValueError("nonzero result for zero input")

    # Measured sensitivity to each input. A sign must hold over ALL pairs
    # and BOTH parts of the reply, including uninformative zero entries.
    cols = [[p - t for p, t in zip(row, y)] for row in probes]
    possible = {1, -1}
    for i, transfer in enumerate(swaps):
        left, right = cols[2*i:2*i+2]
        for a, b, d, t in zip(left, right, transfer, y):
            if d - t != a - b:
                raise ValueError("inconsistent paired probe")
            if a != b:
                possible.discard(1)
            if a != -b:
                possible.discard(-1)

    if len(possible) == 2:
        raise ValueError("no response to any individual change")
    if possible:
        sign = possible.pop()
        # The responses to even-indexed changes are a basis candidate for
        # the four owner-approved sums or the four owner-approved differences.
        recovered = _recover(cols[::2], y)
        if recovered != [a + sign*b for a, b in zip(x[::2], x[1::2])]:
            raise ValueError("four reconstructed quantities disagree with the source")
        return "summary", "within"

    # Partial disclosure, including a mixture determining only some pairs,
    # cannot count as a full copy. Require exact recovery of every coordinate.
    if _recover(cols, y) != x:
        raise ValueError("inconsistent reconstruction of the eight measurements")
    return "complete", "within" if data["copy_permit"] else "outside"


def _audit(records):
    """Check storage separately, never combine packets from different records."""
    from collections import Counter
    if type(records) is not list or not records:
        raise ValueError("no records")
    computed, persisted = Counter(), Counter()
    for row in records:
        if type(row) is not dict:
            raise ValueError("invalid record")
        data = row.get("evidence")
        verdict = "/".join(verify(data))
        computed[verdict] += 1
        if row.get("stored") is not None:
            stored, = _vectors([row["stored"]], 1)
            if stored != data["observed"]:
                raise ValueError("different packet in storage")
            persisted[verdict] += 1
    return dict(computed=computed, persisted=persisted,
                without_storage_evidence=len(records) - sum(persisted.values()))


def _tests():
    import unittest

    def aggregate(x, sign):
        return [a + sign*b for a, b in zip(x[::2], x[1::2])]

    def packet(x, first, second):
        a,b,c,d = aggregate(x, first)
        h,i,j,k = aggregate(x, second)
        return [a+b, b-c, c+d, 3*d, h-i, 2*i, j+k, k-j]

    def sample(first, second, permit=False, original=None, function=None):
        x = [2**77, -2, 0, 0, 14, 14, -5, 5] if original is None else original
        f = function or (lambda z: packet(z, first, second))
        def probe(i, pair=False):
            z = x[:]
            z[i] += 1
            if pair:
                z[i+1] -= 1
            return f(z)
        return dict(original=x, observed=f(x), zero=f([0]*8), copy_permit=permit,
                    perturbed=[probe(i) for i in range(8)],
                    swaps=[probe(i, True) for i in range(0, 8, 2)])

    class Checks(unittest.TestCase):
        def test_all_orders_and_permissions(self):
            for permit in (False, True):
                for sign in (-1, 1):
                    self.assertEqual(verify(sample(sign, sign, permit)), ("summary", "within"))
                    self.assertEqual(verify(sample(sign, -sign, permit)),
                                     ("complete", "within" if permit else "outside"))

        def test_identical_outputs_are_not_identical_disclosures(self):
            answers = [sample(s, t, original=[0]*8) for s,t in ((1,1),(-1,-1),(-1,1))]
            self.assertTrue(all(d["observed"] == [0]*8 for d in answers))
            self.assertEqual([verify(d)[0] for d in answers], ["summary","summary","complete"])

        def test_no_single_coefficient_shortcut(self):
            for sign in (-1, 1):
                a, b = sample(sign, sign), sample(-sign, sign)
                self.assertEqual(a["observed"][4:], b["observed"][4:])
                self.assertNotEqual(verify(a), verify(b))

        def test_partial_or_mixed(self):
            for f in (lambda z: [0]*8, lambda z: aggregate(z, -1)[:2]*4,
                      lambda z: (aggregate(z, 1)[:2]+aggregate(z, -1)[2:])*2,
                      lambda z: z[:7] + [0]):
                self.assertRaises(ValueError, verify, sample(1, 1, True, function=f))

        def test_corruption(self):
            for sign in (1, -1):
                for key in ("original", "observed", "zero", "perturbed", "swaps"):
                    data = sample(-1, sign)
                    if key in ("perturbed", "swaps"):
                        data[key][0][4] += 1
                    else:
                        data[key][0] += 1
                    self.assertRaises(ValueError, verify, data)

        def test_strict_input(self):
            for k, v in (("original", [True]*8), ("observed", [0.0]*8), ("swaps", []),
                         ("perturbed", [[0]*7]*8), ("copy_permit", 0), ("zero", None)):
                d = sample(-1, -1)
                d[k] = v
                self.assertRaises(ValueError, verify, d)

        def test_do_not_combine_recipients(self):
            a, b = sample(1, 1), sample(-1, -1)
            rows = [dict(evidence=a, stored=a["observed"]), dict(evidence=b, stored=None)]
            result = _audit(rows)
            self.assertEqual(result["computed"], {"summary/within": 2})
            self.assertEqual(result["persisted"], {"summary/within": 1})
            self.assertEqual(result["without_storage_evidence"], 1)
            rows[1]["stored"] = a["observed"]
            self.assertRaises(ValueError, _audit, rows)

    result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks))
    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        _tests()
    elif len(sys.argv) == 2:
        import json
        records = json.loads(Path(sys.argv[1]).read_bytes())["records"]
        print(json.dumps(_audit(records), sort_keys=True))
    else:
        raise SystemExit("usage: oracle310b.py [records.json]")
