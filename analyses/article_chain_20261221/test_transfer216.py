import json
import unittest

import transfer216 as x


class TransferTests(unittest.TestCase):
    def test_multiple_records_in_one_family(self):
        table = x.library([('a',1,1),('a',1,1),('b',None,1),('b',2,1),('a',2,0)])
        self.assertEqual(x.select(3,1,table,1),2)
        self.assertEqual(x.select(3,1,table,2),3)
        self.assertEqual(x.select(3,2,table,1),3)
        self.assertEqual(x.select(3,None,table,1),3)

    def test_only_compatible_masks_and_unanimity(self):
        table = x.library([('a',1,1),('b',1,1)])
        for k in range(1,64):
            self.assertEqual(x.select(k,1,table,2),2 if k&2 else k)
            self.assertEqual(x.select(k,2,table,1),k)

    def test_missing_signature_stays_unknown(self):
        self.assertIsNone(x.describe(({},[],0),True))
        self.assertIsNone(x.describe(({},[1,2],0),True))

    def test_preceding_status_only(self):
        a = dict(target='x',method='GET',path='/',status=200)
        b = dict(target='y',method='GET',path='/example',status=401,phase=5)
        for exact in (True,False):
            self.assertEqual(x.describe((b,[(a,0)],True),exact),
                             x.describe((dict(b,phase=1,status=200),[(a,0)],False),exact))

    def test_no_seed_across_folds(self):
        with self.assertRaises(ValueError):
            x.compare([('L','S',0,[]),('R','T',0,[])],False,False)

    def test_ceiling(self):
        data = json.loads((x.HERE/'transfer216.json').read_bytes())
        self.assertEqual(data['optimistic']['cells'],[[2,4],[16,8]])
        self.assertEqual(data['optimistic']['when_only_description'],16)
        for k,z in data['results'].items():
            self.assertEqual(sum(z['coverage'].values()),28)
            for mode in ('single','bursts'):
                c = z['counts']
                self.assertEqual(c[mode+'/0'],c[mode+'/2'])
                self.assertEqual(c[mode+'/1']['q0'],c[mode+'/0']['q0'])
                y = {'family/exact':2,'profile/exact':1}.get(k,0)
                self.assertEqual(c[mode+'/1']['first']['exact'],y)
                self.assertEqual(c[mode+'/1']['all']['changed'],y)
