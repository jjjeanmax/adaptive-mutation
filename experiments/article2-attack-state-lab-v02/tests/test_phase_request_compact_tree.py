import json
from pathlib import Path
from random import Random
import unittest

import phase_request_compact_tree as compact
from phase_request_dispatch_tree import DispatchModel
from phase_request_task_intake import UNKNOWN, METHOD, COUNT, DEPTH
from phase_request_handler_history import WIDTH


MODEL = json.loads((Path(__file__).resolve().parents[3] /
                    'analyses/article_chain_20261221/model222.json').read_bytes())


def split_all(i):
    # Repeated splits on one feature exercise the -1 sentinel through 12.
    rows = []
    for value in range(-1, 12):
        j = len(rows)
        rows.append([i, 2 * value, j + 1, j + 2])
        rows.append([-1] + [1_000_000 * (q == value % 6) for q in range(6)])
    rows.append([-1, 1_000_000, 0, 0, 0, 0, 0])
    return dict(MODEL, phase=rows)


class CompactTest(unittest.TestCase):
    def test_all_features(self):
        for i in range(WIDTH):
            model = split_all(i)
            ref, fast = DispatchModel(model), compact.CompactModel(model)
            for n in range(DEPTH + 1):
                for v in range(2):
                    for key in (0, n):
                        h = tuple((v ^ (j % 2 if key else 0), j % 3, j * COUNT + 1 if key else 0)
                                  for j in range(n))
                        args = (h, 'POST' if v else 'GET', key, 2)
                        self.assertEqual(ref.infer(*args), fast.infer(*args), (i, n, v, key))

    def test_archive_model_random_valid_inputs(self):
        ref, fast = DispatchModel(MODEL), compact.CompactModel(MODEL)
        rng = Random(230)
        for size in list(range(49)) * 28:
            h = tuple((rng.randrange(2), rng.randrange(3), rng.randrange(5 * COUNT))
                      for _ in range(size))
            for method in METHOD:
                for kind in range(COUNT):
                    args = h, method, rng.randrange(5), kind
                    self.assertEqual(ref.infer(*args), fast.infer(*args))

    def test_missing_and_arbitrary_precision(self):
        ref, fast = DispatchModel(MODEL), compact.CompactModel(MODEL)
        for key in [0, 2**31, 2**63 - 1, 2**63, 2**165]:
            h = ((1, 1, key * COUNT + 3),) + ((0, 2, key * COUNT),) * 4
            self.assertEqual(fast.infer(h, 'GET', key, 0), UNKNOWN)
            for args in [(h, 'GET', key, 2), (h[:-1], 'POST', 0, 0), ((), 'GET', key, 1)]:
                self.assertEqual(fast.infer(*args), ref.infer(*args))

    def test_invalid_is_unknown(self):
        fast = compact.CompactModel(MODEL)
        for h in [None, [], ((0, 0, 0),) * (DEPTH + 1), ('bad',), ((1,),), ([],),
                  ((False, 1, 1),), ((2, 0, 1),), ((0, -1, 0),), ((1, 3, 0),),
                  ((0, 2, -1),), ((0, 1, 0.0),), ((1, 1, None),), ((0, 1, 2**95), (0, 0, False))]:
            self.assertEqual(fast.infer(h, 'GET', 1, 2), UNKNOWN)
        for op in [('GET', 0, True), ('POST', False, 1), ('GET', -1, 0),
                   ('GET', 'oops', 3), ('GET', 0, COUNT), ('get', 1, 0), ([], 1, 1)]:
            self.assertEqual(fast.infer((), *op), UNKNOWN)
        with self.assertRaises(ValueError):
            compact.CompactModel(dict(MODEL, phase=[[0, 2, 0, 0]]))

    @unittest.skipUnless(compact.NATIVE, 'optional CPython accelerator')
    def test_invalid_native_graph(self):
        self.assertTrue(compact.CompactModel(MODEL).native)
        for node in [None, (), (0, (0,) * 14), (WIDTH, (0,) * 14), (-1, (0, 0)),
                     (-1, (1, 64)), (-1, (True, 1)), (1, []), (1, (1,) * 14)]:
            self.assertIsNone(compact._native((node,), 0, (), 1, 0, 1))
