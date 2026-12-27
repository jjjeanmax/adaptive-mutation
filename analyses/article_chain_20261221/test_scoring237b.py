import json
from multiprocessing import get_context
from pathlib import Path
import unittest

import score237b as s


class HeaderComparison(unittest.TestCase):
    def test_pipe_shutdown(self):
        left,right = get_context('spawn').Pipe()
        sender = s.h.StartChannel(left,None)
        consumer = s.h.StartChannel(right,None)
        with consumer:
            sender.send((4096,0,'plain',1))
            self.assertEqual(consumer.recv(),(4096,0,'plain',1))
            sender.send((1,1,1))
            self.assertEqual(consumer.recv(),(1,1,1))
            sender.send(None)
            self.assertIsNone(consumer.recv())
            sender.close()
        self.assertTrue(left.closed and right.closed)

    def test_order_and_accounting(self):
        result = json.loads(s.DEST.read_bytes())
        self.assertEqual(s.a.c.digest(s.h.DEST),s.LOCK)
        self.assertEqual(result['records'],s.LOCK)
        self.assertEqual(result['baseline'],s.g.LOCK)
        self.assertEqual(s.a.c.digest(Path(s.__file__)),result['script'])
        self.assertIsNone(result['corporate'])
        self.assertIsNone(result['original_delivery'])
        for key,out in result['stats'].items():
            mode,size,repeat,link,cut = key.split('/')
            ref = result['stats'][f'{mode}/{size}/{repeat}/pipe/{cut}']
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
