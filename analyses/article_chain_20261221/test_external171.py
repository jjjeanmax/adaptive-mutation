import itertools
from pathlib import Path
import tempfile
import unittest

import external171 as e


class TestArchive(unittest.TestCase):
    def test_only_unique_ids(self):
        row = dict(changeset='1', label='true')
        self.assertEqual(e.read_labels([row]), {'1':1})
        with self.assertRaises(ValueError):
            e.read_labels([row,row])

    def test_trusts_neither_filename_nor_size(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'labels.tsv'
            p.write_bytes(b'changeset\tlabel\n1\tFalse\n')
            with self.assertRaises(ValueError):
                e.load(Path(d),p.name)

    def test_clock(self):
        self.assertEqual(e.stamp('2014-12-01 01:00:00+01:00'),
                         e.stamp('2014-12-01 00:00:00+00:00'))
        for bad in ('2014-12-01 01:00:00','2014-12-01 00:00:00.01+00:00'):
            with self.assertRaises(ValueError):
                e.stamp(bad)

    def test_early_group(self):
        early=[(0,'node','create'),(0,'node','create'),(0,'way','delete')]
        full=early+[(1,'way','modify')]
        a,b=dict(e.signatures(early)),dict(e.signatures(full[::-1]))
        self.assertEqual(a['first/counts'],b['first/counts'])
        self.assertEqual(len(b['first/types']),2)
        self.assertNotEqual(a['full/counts'],b['full/counts'])

    def test_exhaustive(self):
        for cells in ([(41,0),(0,34),(1,1),(3,4),(1,1),(3,6),(1,1),(2,1)],
                      [(44,0),(0,37),(2,3),(1,1),(4,6),(1,1)],[(9,9)]):
            ans=e.ceiling(cells)
            n,p=map(sum,zip(*cells))
            legal=[]
            for rules in itertools.product((0,1,2),repeat=len(cells)):
                a,b,c,d=(sum(cell[t] for cell,r in zip(cells,rules) if r==label)
                         for t,label in ((0,0),(1,1),(0,1),(1,0)))
                if 20*c<=n and 20*d<=p:
                    legal.append((a,b))
            self.assertEqual(ans['max_correct_at_five_percent'],max(x+y for x,y in legal))
            self.assertEqual(ans['simultaneous'],any(5*x>=4*n and 5*y>=4*p for x,y in legal))

    def test_unvalidated_not_counted(self):
        row={'From':'source','Validated':'','SPAM':'Y','Import':'N','Tagging Error':'N'}
        self.assertEqual(e.join({'1':0},{'1':row})['reviewed'],0)
        self.assertEqual(e.join({'1':0},{'1':dict(row,Validated='Y')})['SPAM/0'],1)
