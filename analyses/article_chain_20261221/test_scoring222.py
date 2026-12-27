import json
import unittest

import score222 as s
from capture222 import HERE, HandlerPhase, forecasts, encode, decode
from fit222 import MODEL, MODES
from fit222b import collapsed


class Scores(unittest.TestCase):
    def test_paired_no_status_filter_and_no_reuse(self):
        refs = [(1,4,4,'strict',None),(0,0,4,None,None),(1,4,4,None,None),
                (0,0,4,None,None),(None,None,4,None,None)]
        keys = [((0,'POST','A','a'),4)]*3+[((1,'POST','A','a'),4)]*2
        self.assertEqual(list(s.paired(refs,keys)),[(4,1,0)])
        cols = len(s.METHODS)
        outputs = [(m,)*cols for m in (16,1,1,16,63)]
        cells = s.grade(refs,keys,outputs)
        self.assertEqual(cells['old/same_q4']['both'],1)
        self.assertEqual(cells['old/forward_q0']['excluded'],1)
        self.assertEqual(cells['old/strict_q4']['correct'],1)
        self.assertEqual(cells['old/unresolved']['n'],1)

    def test_timeout_unknown_never_uses_its_own_reply(self):
        model = HandlerPhase(json.loads(MODEL.read_bytes()))
        def replay(code,flip):
            events = [(1,0,('GET',0,1),200),(2,1,('GET',1,2),404),
                      (3,None,flip,200),(4,None,1-flip,404),(5,2,('POST',0,4),code)]
            return [forecasts(events,7,mode,bytes([1]*12),model) for mode in MODES]
        self.assertEqual(replay(200,0),replay(503,0))
        self.assertEqual(replay(200,0),replay(200,1))

    def test_semantics_removed(self):
        a = [(1,7,('GET',0,1),200),(2,None,1,200)]
        self.assertEqual(collapsed(a),collapsed([(1,7,('GET',0,5),200),a[1]]))
        self.assertNotEqual(collapsed(a),collapsed([(1,7,('GET',0,0),200),a[1]]))

    def test_integrity(self):
        info = encode(bytes([1,1,1,1,63]))
        self.assertEqual(decode(info),bytes([1,1,1,1,63]))
        info[1] += 1
        self.assertRaises(ValueError,decode,info)
        with self.assertRaises(ValueError):
            list(s.assembled(bytes([1]*5),bytes([1]*5)))

    def test_whole_archive(self):
        d = json.loads((HERE/'score222.json').read_bytes())
        self.assertEqual(d['predictions'],s.LOCK)
        self.assertEqual(d['control'],s.CONTROL)
        self.assertIsNone(d['live'])
        self.assertIsNone(d['corporate'])
        for part,n in [('test',36),('r04',72),('r06',216)]:
            for mode in MODES:
                for method in s.METHODS:
                    key = f'{part}/{mode}/{method}/'
                    self.assertEqual(d['runs'][key+'all']['n'],n)
                    all_rows = d['rows'][key+'all']
                    self.assertEqual(all_rows['n']+d['rows'][key+'unresolved']['n'],s.a.N[part])
                    for tag in ('n','excluded','correct','ambiguous'):
                        self.assertEqual(sum(d['rows'][key+f'q{q}'][tag] for q in range(6)),
                                         all_rows[tag])
