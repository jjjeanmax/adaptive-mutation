"""Independent arithmetic checks of the local three-process measurement."""
from collections import Counter
import json
from pathlib import Path
import unittest

import score259c as timed


class TestEarlyReceipt(unittest.TestCase):
    def test_strict_across_routes(self):
        new = [1,15,16,1,13,5,7,9,14,15,21,1,1,1]
        old = [1,15,16,1,6,5,7,9,12,13,21,1,1,1]
        v = timed.evaluate(new,0,old)
        self.assertEqual((v['both_routes'],v['before_ready'],v['correct_written_early']),(1,1,0))
        old[2] = 9
        self.assertEqual(timed.evaluate(new,0,old)['both_routes'],0)
        new[4] = 9
        self.assertEqual(timed.evaluate(new,0,old)['before_ready'],0)

    def test_each_record(self):
        data = json.loads(timed.DEST.read_bytes())
        self.assertEqual(data['script'],timed.a.c.digest(Path(timed.__file__)))
        self.assertIsNone(data['corporate'])
        self.assertIsNone(data['primary_delivery'])
        self.assertEqual(data['seal'],timed.LOCK)
        seen = Counter()
        ceiling, received = Counter(), Counter()
        for i,mode,size,rows,prior in timed.evidence():
            k = f'{mode}/{size}'
            for row,old in zip(rows,prior,strict=True):
                seen[k] += 1
                if all(r[0] for r in data['per_run'][k][i]):
                    earliest = min(*row[1:3],*old[1:3])
                    ceiling[k] += row[5]<earliest
                    received[k] += row[-1] and row[7]<earliest
                _,left,right,arrived,ready,issued,read,valid,use,end,back,mask,chosen,present = row
                self.assertEqual(mask,old[-3])
                self.assertEqual(chosen,mask if present and use<250_000_000 else 63)
                for q in range(6):
                    cell = timed.evaluate(row,q,old)
                    local = bool(present and chosen==2**q and issued<read and
                                 valid<use and end<250_000_000)
                    self.assertEqual(cell['local'],local)
                    self.assertEqual(cell['both_routes'],local and
                                     all(valid<t for t in (left,right,old[1],old[2])))
                    self.assertEqual(cell['before_ready'],local and valid<ready)
                    self.assertEqual(cell['correct_written_early'],local and end<left and end<right)
        self.assertEqual(ceiling,{'clean/4096':1539,'both_bursts/4096':1501,
                                  'clean/65536':2311,'both_bursts/65536':2311})
        self.assertEqual(received,{'clean/4096':128,'both_bursts/4096':125,
                                   'clean/65536':2311,'both_bursts/65536':2311})
        self.assertEqual(seen,{k:6088 for k in data['calls']})

    def test_per_run_criteria(self):
        data = json.loads(timed.DEST.read_bytes())
        b = json.loads(timed.prev.DEST.read_bytes())
        for k,runs in data['per_run'].items():
            full = [rows for rows in runs if all(r[0] for r in rows)]
            self.assertEqual(len(full),4)
            self.assertEqual(sum(r[0] for rows in full for r in rows),2311)
            for name in timed.METRICS:
                ix = data['fields'].index(name)
                passes = sum(all(100*r[ix]>=80*r[0] and 100*max(r[2],r[5])<=5*r[0]
                                 for r in rows) for rows in full)
                self.assertEqual(data['full_pass'][k][name],passes)
                self.assertEqual(sum(r[ix] for rows in runs for r in rows),data['calls'][k]['all'][name])
            self.assertEqual(data['full_pass'][k]['both_routes'],4 if k.endswith('/65536') else 0)
            for tag in ('all','first','pairs','pair_q3',*(f'q{q}' for q in range(6))):
                cell = data['calls'][k][tag]
                self.assertEqual(cell['issued'],b['calls'][k][tag]['issued'])
                self.assertLessEqual(cell['both_routes'],cell['paired'])
                self.assertLessEqual(cell['paired'],cell['local'])
                self.assertLessEqual(cell['local'],cell['issued'])


if __name__ == '__main__':
    unittest.main()
