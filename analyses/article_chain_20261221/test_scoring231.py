import json
import unittest

import score231 as s
import fit231


class ScoreChecks(unittest.TestCase):
    def test_examples(self):
        rows = list(fit231.examples([(1,1),(2,2),(4,3)]))
        self.assertEqual(rows,[((2,),3,1),((1,2),3,1),((1,),3,2)])
        self.assertEqual(list(fit231.examples([(1,1),(2,2),(2+fit231.GAP,3)])),
                         [((2,),3,1),((1,2),3,1)])

    def test_forecast(self):
        d = json.loads(s.h.SEAL.read_bytes())
        self.assertEqual(s.verify_or_write(s.h.SEAL,d,False),s.LOCK)
        self.assertEqual(d['pins'],s.h.pins())
        self.assertEqual(len(d['records']),648)
        self.assertEqual(len(fit231.continuation(json.loads(fit231.RULES.read_bytes())['rows'])),227)
        self.assertFalse(any(v[3] for v in d['records'].values()))

    def test_totals(self):
        d = json.loads(s.DEST.read_bytes())
        self.assertEqual(d['seal'],s.LOCK)
        self.assertEqual(d['script'],s.a.c.digest(s.HERE/'score231.py'))
        for m,expected in zip(s.MODES,[(129,2,85),(102,2,74)],strict=True):
            keys = [f'{p}/{m}/tail' for p in s.a.PARTS]
            self.assertEqual(sum(d['delta'][k]['n'] for k in keys),223162)
            self.assertEqual(tuple(sum(d['delta'][k][col] for k in keys)
                                  for col in ('min_gain','max_extra','rescued_q0')),expected)
            self.assertFalse(d['transfer'][keys[-1]])
            for k in keys:
                self.assertEqual(d['known_lane'][k]['q0']['new_errors'],0)
                self.assertEqual(d['known_lane'][k]['strict_q4']['gain'],0)
                self.assertEqual(d['delta'][k]['lost_pairs']+d['delta'][k]['gained_pairs'],0)
                self.assertFalse(all(item['robust'] for item in d['limits'][k].values()))
                self.assertEqual(sum(r[0] for r in d['runs'][k]),d['delta'][k]['n'])
