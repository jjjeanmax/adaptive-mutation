import json
from pathlib import Path
import unittest

import score238b as s


class ReadComparison(unittest.TestCase):
    def test_nonblocking_first_read(self):
        class Ticket:
            def __init__(self, hit):
                self.calls, self.hit = 0, hit
            def probe_group(self, index):
                self.calls += 1
                if self.calls==self.hit:
                    return ((2,4),(1,3))
        for size in (4096,65536):
            for hit in range(6):
                for seq in ((0,1),(1,0)):
                    ticket = Ticket(hit)
                    raw = s.b.z.BODY[:size]
                    start = s.h.now()
                    group = s.h.early(raw,ticket,seq,start,s.Counter())
                    self.assertTrue(all(v==s.zlib.compress(raw) for _,v in group))
                    self.assertEqual(ticket.calls, hit if 1<=hit<=4 else 4)
                    head = s.v.Head(1,0,0,0,0,0,0,0,0)
                    prev = None
                    for j in seq:
                        row = s.v.Row(j,j,2,4,*group[j][0])
                        prev = s.check_early(row,head,prev)
                        with self.assertRaises(ValueError):
                            s.check_early(row._replace(probe1=row.half+1),head,prev)

    def test_order_and_accounting(self):
        result = json.loads(s.DEST.read_bytes())
        self.assertEqual(s.a.c.digest(s.h.DEST),s.LOCK)
        self.assertEqual(result['records'],s.LOCK)
        self.assertEqual(result['baseline'],s.last.LOCK)
        self.assertEqual(s.a.c.digest(Path(s.__file__)),result['script'])
        self.assertIsNone(result['corporate'])
        self.assertIsNone(result['original_delivery'])
        for key,out in result['stats'].items():
            mode,size,repeat,link,cut = key.split('/')
            ref = result['stats'][f'{mode}/{size}/{repeat}/direct/{cut}']
            first = out['leading']
            self.assertEqual(first['n'],917)
            self.assertEqual(first['ready_shared'],first['chosen_shared']+first['wait_cross'])
            self.assertLessEqual(first['published_shared'],first['chosen_shared'])
            self.assertLessEqual(first['ready_shared'],first['correct'])
            g = out['all']
            self.assertEqual(sum(g[k] for k in ('first_hit','second_hit','batched','absent')),6088)
            self.assertLessEqual(g['shared'],g['published_shared'])
            for tag in ('first','pair','all',*(f'q{i}' for i in range(6))):
                row = out[tag]
                self.assertLessEqual(row['historical'],row['shared'])
                self.assertLessEqual(row['shared'],row['timely'])
                self.assertLessEqual(row['timely'],row['used_correct'])
                if tag!='pair':
                    for field in ('correct','excluded'):
                        self.assertEqual(row[field],ref[tag][field])
            for group in ('runs','phases'):
                self.assertTrue(set(out['historical_'+group])<=set(out['shared_'+group])
                                <=set(out['timely_'+group]))


if __name__=='__main__':
    unittest.main()
