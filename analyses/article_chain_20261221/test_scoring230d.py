import json
import unittest

import score230d as s


class TestPendingScore(unittest.TestCase):
    def test_whole_block_assignment(self):
        # The two observations cannot both be routine or both q4.
        self.assertEqual(s.delta([], [((0,1), ((0,4),(4,0)))], [49,49], [16,16]), (1,1))
        self.assertEqual(s.delta([], [((0,1), ((0,4),(4,0)))], [49,49], [16,49]), (0,1))

    def test_no_double_count(self):
        self.assertEqual(s.delta([(0,3),(1,4),(2,0)], [], [49,16,49], [16,16,16]), (0,1))

    def test_preserve_pairs(self):
        refs = [(0,0,4,None,0),(1,4,4,'strict',0)]
        d,c = s.compare([16,16],[49,49],refs,[(4,0,1)],[(0,0),(1,4)],[])
        self.assertEqual((d['min_gain'],d['max_extra']), (1,1))
        self.assertEqual(c['strict_q4']['gain'],1)
        self.assertEqual(c['pairs_q4']['routine_excluded'],1)
        self.assertEqual(d['gained_pairs'],0)

    def test_all_requests(self):
        frozen = json.loads(s.h.SEAL.read_bytes())
        self.assertEqual(s.verify_or_write(s.h.SEAL,frozen,False),s.LOCK)
        d = json.loads(s.DEST.read_bytes())
        self.assertEqual(d['seal'],s.LOCK)
        self.assertEqual(d['script'],s.a.c.digest(s.HERE/'score230d.py'))
        self.assertEqual(len(frozen['records']),648)
        for mode,expected in zip(s.MODES,[(632,96,85),(544,85,74)],strict=True):
            keys = [f'{part}/{mode}' for part in s.a.PARTS]
            self.assertEqual(sum(d['counts'][k]['n'] for k in keys),223162)
            self.assertEqual(sum(d['counts'][k]['unresolved'] for k in keys),2432)
            self.assertEqual(sum(d['counts'][k]['stops'] for k in keys),0)
            rows = [k+'/preferred_relay' for k in keys]
            self.assertEqual((*[sum(d['delta'][k][col] for k in rows)
                                for col in ('min_gain','max_extra')],
                              sum(d['known_lane'][k]['q0']['new_errors'] for k in rows)),expected)
            for k in rows:
                self.assertFalse(d['transfer'][k])
                self.assertEqual(d['known_lane'][k]['strict_q4']['gain'],0)
                self.assertEqual(d['delta'][k]['lost_pairs']+d['delta'][k]['gained_pairs'],0)
                self.assertFalse(all(item['robust'] for item in d['limits'][k].values()))
                self.assertEqual(sum(r[0] for r in d['runs'][k]),d['delta'][k]['n'])
