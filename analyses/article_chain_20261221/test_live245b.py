"""Воспроизводимые проверки. Не перезаписывают серию."""
from copy import deepcopy
from itertools import permutations
import unittest

import live245b as x
import score245b as score

KEY = [2,3,17,211,3]


class Cases(unittest.TestCase):
    def setUp(self):
        self.data = [[KEY,1,[1,2]],[KEY,2,[3,4]]]

    def test_orders(self):
        for p in permutations(x.FIELDS):
            rows = [[KEY,2,p[:2]],[KEY,1,p[2:4]]]
            for f in x.FIELDS:
                self.assertEqual(x.model.predict(KEY,rows,[KEY,f]),
                                 (p[-1],1 if p[-1]==f else -1))

    def test_mismatch(self):
        for j in range(len(KEY)):
            other = KEY[:]
            other[j] += 1
            invalid = [[other,1,[1,2]],self.data[1]]
            self.assertEqual(x.model.predict(KEY,invalid,[KEY,5]),(0,0))
            self.assertEqual(x.model.predict(KEY,self.data,[other,5]),(5,0))

    def test_untrusted(self):
        for rows in [None, self.data[:1], self.data*2, self.data[:1]*2,
                     [[KEY,1,[True,2]],self.data[1]],
                     [[KEY,1,[3,2]],self.data[1]],
                     [[KEY,1,[2,2]],self.data[1]]]:
            self.assertEqual(x.model.predict(KEY,rows,[KEY,5]),(0,0))
        for doc in [None, [], [KEY,True], [KEY,0], [KEY,5,4]]:
            self.assertEqual(x.model.predict(KEY,self.data,doc),(5,0))

    def test_common_loss(self):
        bad, doc = x.observe(self.data,[KEY,2],10)
        value, valid = x.model.predict(KEY,bad,doc)
        self.assertNotEqual(value,5)
        self.assertEqual(valid,1)

    def test_reference(self):
        self.assertEqual(score.effect(4,[4,4,4,4,3,5,4,4,4,4]),3)
        for out in ([4]*10,[3,5]*5,[3,6]+[4]*8):
            with self.assertRaises(ValueError):
                score.effect(4,out)

    @unittest.skipUnless(x.DEST.exists(),'До основной серии')
    def test_saved(self):
        regenerated = score.result()
        self.assertEqual(regenerated,x.json.loads(score.OUT.read_bytes()))
        self.assertEqual(regenerated['n'],2200)
        self.assertEqual(regenerated['comparisons']['role_pairs'],1100)
        self.assertEqual(regenerated['bounds']['clean_field_current']['max_hits'],40)

    @unittest.skipUnless(x.DEST.exists(),'До основной серии')
    def test_bad_rows(self):
        data = x.json.loads(x.zlib.decompress(score.b64decode(x.DEST.read_bytes())))
        data['rows'] = data['rows'][:44]
        score.score(data,True)
        mutations = [
            lambda row: row['changed'].clear(),
            lambda row: row['owner'].__setitem__(2,row['end']),
            lambda row: row['arms']['direct']['reply'].__setitem__('issued',0),
            lambda row: row['arms']['control'].__setitem__('use',0),
            lambda row: row['adds'].append([KEY,3,[4,5]]),
        ]
        for change in mutations:
            edited = deepcopy(data)
            change(edited['rows'][0])
            with self.assertRaises(ValueError):
                score.score(edited,True)


if __name__ == '__main__':
    unittest.main()
