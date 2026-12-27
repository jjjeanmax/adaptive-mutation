"""Пересчёт и отрицательные проверки записей 246Б2."""
from base64 import b64decode
from copy import deepcopy
import json
import unittest
import zlib
import score246b2 as s
from score246b2 import x,q


class Probe(unittest.TestCase):
    def test_schedule(self):
        plan=q.schedule()
        self.assertEqual(len(plan),1960)
        self.assertEqual(len(set(plan)),1960)

    def test_legacy(self):
        self.assertEqual(s.base_audit()['explanation']['pair'],[63,63])

    def test_boundary(self):
        for v in (1,5):
            self.assertFalse(s.overlaps(dict(available=v,previous_begin=1,previous_done=5)))
        self.assertTrue(s.overlaps(dict(available=3,previous_begin=1,previous_done=5)))

    @unittest.skipUnless(q.DEST.exists(),'До основной серии')
    def test_saved(self):
        d=s.result()
        self.assertEqual(d,json.loads(s.OUT.read_bytes()))
        self.assertEqual(d['counts']['all']['model_called'],1568)
        for k in ('closed','revoke','other','first'):
            self.assertEqual(d['counts'][k]['used'],0)

    @unittest.skipUnless(q.DEST.exists(),'До основной серии')
    def test_corruption(self):
        d=json.loads(zlib.decompress(b64decode(q.DEST.read_bytes())))
        rec=next(r for r in d['pairs'] if r['kind']=='active')
        for k,v in (('args',[]),('previous',-1),('past',[]),('frame',False),
                    ('lane',1),('done',0),('start',0),('other',[[0,1,1]])):
            row=deepcopy(rec['runs']['observed'])
            row[k]=v
            with self.assertRaises(ValueError):
                s.validate(row,'active',rec['old'],rec['cur'],True)


if __name__=='__main__':
    unittest.main()
