import json
from pathlib import Path
import unittest

import score238 as s


class BatchComparison(unittest.TestCase):
    def test_checks_clock_boundaries(self):
        head = (1,1,1,2,4,8,9,10,7)
        run = ([(head, [None, None])],[])
        self.assertEqual(s.validate_stamps(run,[4],True),{1:4})
        self.assertEqual(s.validate_stamps(run,[8],False),{1:8})
        for stamp,direct in ((3,True),(9,True),(4,False),(True,True)):
            with self.assertRaises((ValueError, AssertionError)):
                s.validate_stamps(run,[stamp],direct)
        with self.assertRaises((ValueError, AssertionError)):
            s.validate_stamps(([(head,[None])],[]),[4],True)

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
            ref = result['stats'][f'{mode}/{size}/{repeat}/base/{cut}']
            first = out['leading']
            self.assertEqual(first['n'],917)
            self.assertEqual(first['ready_shared'],first['chosen_shared']+first['wait_cross'])
            self.assertLessEqual(first['published_shared'],first['chosen_shared'])
            self.assertLessEqual(first['ready_shared'],first['correct'])
            if link=='base':
                self.assertEqual(first['wait_ns'],0)
                self.assertEqual(first['wait_cross'],0)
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
