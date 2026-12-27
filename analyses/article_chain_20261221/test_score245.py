"""Saved protected-observer results and synthetic availability edge cases."""
from collections import defaultdict
import json
import unittest

import score245 as s
import external245 as ext


class Timing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(s.OUT.read_bytes())

    def test_pins(self):
        self.assertEqual(self.data['records'],s.digest(s.h.OUT))
        self.assertEqual(self.data['records'],s.INDEX.read_text().strip())
        self.assertEqual(self.data['program'],s.digest(s.Path(s.__file__)))
        self.assertEqual(self.data['meta']['pins'],s.h.pins())
        self.assertIsNone(self.data['meta']['corporate'])
        self.assertIsNone(self.data['meta']['original_delivery'])

    def test_control_does_not_confirm_binding(self):
        for k,runs in self.data['runs'].items():
            summary = self.data['totals'][k]
            self.assertEqual(len(runs),12)
            for x in [*runs,summary]:
                c = x['diagnostic']
                self.assertEqual(c['n'],x['six']['stats']['total']['n'])
                self.assertLessEqual(c['strict'],x['four']['stats']['total']['strict'])
                self.assertEqual(c['strict'],x['six']['stats']['total']['strict'])
                if k.endswith('at_entry'):
                    self.assertLessEqual(c.get('rechecked_in_time',0),c['strict'])
                    self.assertEqual(c.get('rechecked_in_time',0),
                        sum(p.get('strict',0) for p in x['verified']['phases']))
                    self.assertLessEqual(sum(p.get('complete',0) for p in x['verified']['phases']),
                                         c.get('before_control',0))
            self.assertEqual(summary['six']['stats']['pairs']['n'],524)
            self.assertEqual(summary['six']['stats']['changes']['n'],108)
            self.assertEqual(summary['diagnostic']['n'],6088)
            if k.endswith('at_entry'):
                self.assertEqual(summary['six']['full_passed'],4 if '/65536/' in k else 0)
                self.assertEqual(summary['verified']['full_passed'],0)
                self.assertFalse(summary['verified']['passed'])
                for field in ('correct','excluded','n'):
                    self.assertEqual([x.get(field,0) for x in summary['six']['phases']],
                        [x.get(field,0) for x in self.data['totals'][k[:-8]+'direct']['six']['phases']])

    def test_local_reconstruction(self):
        size = 4096
        length = len(s.zlib.compress(s.h.h.prev.b.z.BODY[:size]))
        events = [dict(op=op,token='a',issued=3,until=200)
                  for op in ('bind','work')]
        events.append(dict(at=5,calls=[dict(token='a',available=4)]))
        batch = [(events,[0],None)]
        def read(**kw):
            values = dict(owner=0,main=4,fixed=63,slot=0,life=195,begin=4,ready=8,
                          at=10,tested=13,used=14,done=15,a=4,b=63,length=length)
            row = list((values | kw).values())
            log = [([2,3,200,201],[row])]
            return s.local((log,[[0,row[-3],row[-2],length]]),'at_entry',0,size,batch,
                           [(4,63)],defaultdict(list))
        self.assertEqual(read()[0][1].selected,3)
        self.assertEqual(read(used=195,done=196,a=63)[0][1].main,63)
        for kw in (dict(used=195,done=196),dict(used=12),dict(life=196),
                   dict(begin=2),dict(main=63),dict(slot=1),dict(owner=1),
                   dict(a=63),dict(length=length-1)):
            with self.assertRaises((ValueError,RuntimeError,AssertionError)):
                read(**kw)

    def test_reverse_schedule(self):
        for i in range(12):
            for mode in s.MODES:
                a = s.h.sequence(i,mode,0)
                self.assertEqual(a,s.h.sequence(i,mode,1)[::-1])
                self.assertEqual(set(a),set(s.h.ARMS))

    def test_external_precision(self):
        self.assertEqual(ext.precision('2026-01'),'month')
        self.assertEqual(ext.precision('2026-01-30'),'day')
        self.assertEqual(ext.precision('2026-01-30T00:00Z'),'minute')
        with self.assertRaises(ValueError):
            ext.precision('2026-01-30T00:00:00.250Z')
        with self.assertRaises(ValueError):
            ext.verify(b'{}')
        rows = json.loads(ext.OUT.read_bytes())
        self.assertEqual(rows['blob'],ext.BLOB)
        self.assertEqual(rows['by_level']['fully-autonomous'],
                         dict(day=103,month=6,entries=109,records=38,with_timeline=26))
        self.assertEqual(sum(r['entries'] for r in rows['by_level'].values()),270)
        self.assertFalse({'session_id','task_id','phase'} & set(rows['field_names']))


if __name__=='__main__':
    unittest.main()
