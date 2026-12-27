import json
from pathlib import Path
from random import Random
import unittest

from phase_request_path_model import PathModel, feature
from phase_request_task_intake import TaskModel, UNKNOWN
from phase_request_handler_history import signature, COUNT
from phase_request_two_lines import METHOD, DEPTH


class PathTests(unittest.TestCase):
    def test_features(self):
        rng = Random(227)
        for size in list(range(DEPTH+1))*6:
            h = tuple((rng.randrange(2),rng.randrange(3),rng.randrange(6*COUNT))
                      for _ in range(size))
            for method in METHOD:
                service,kind = rng.randrange(6),rng.randrange(COUNT)
                expected = signature(h,method,service,kind)
                self.assertEqual(expected,tuple(feature(i,h,METHOD[method],service,kind)
                                                for i in range(len(expected))))

    def test_equivalence(self):
        path = Path(__file__).resolve().parents[3]/'analyses/article_chain_20261221/model222.json'
        model = json.loads(path.read_bytes())
        direct,lazy = TaskModel(model),PathModel(model)
        rng = Random(22701)
        for j in range(1200):
            h = tuple((rng.randrange(2),rng.randrange(3),rng.randrange(6*COUNT))
                      for _ in range(rng.randrange(DEPTH+1)))
            for method in METHOD:
                for kind in range(COUNT):
                    service = rng.randrange(6)
                    self.assertEqual(lazy.infer(h,method,service,kind),
                                     direct.infer(h,method,service,kind))

    def test_missing_and_invalid(self):
        model = dict(phase=[[-1,1000000,0,0,0,0,0]],owner=[[-1,500000,500000]],
                     threshold=50,cuts=[50]*6,lookup=[63]*COUNT)
        m = PathModel(model)
        self.assertEqual(m.infer(None,'GET',0,1),UNKNOWN)
        self.assertEqual(m.infer((),'GET',0,0),UNKNOWN)
        self.assertEqual(m.infer((),'GET',True,1),UNKNOWN)
        self.assertEqual(m.infer((),'GET',0,1),(1,1))
        model['phase'][0] = [70,0,1,1]
        with self.assertRaises(ValueError):
            PathModel(model)
