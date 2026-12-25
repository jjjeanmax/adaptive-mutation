"""Exercise count saturation, support cutoffs, and loss of identification."""
from itertools import product
import unittest

from phase_case_context import BOTH, TP_ONLY, BP_ONLY, verdict
from phase_case_multiplicity import Profile, Shape, contains, views


def sig(role, kind='User'):
    return ('category','detector','title','technique',kind,role)


class Counts(unittest.TestCase):
    def test_role_set_and_shared_id_loss(self):
        rows = [(sig('a'),('User','1')), (sig('b'),('User','1')),
                (sig('b'),('User','2')), (sig('c'),None)]
        full, lost, empty = views(rows)
        self.assertEqual(full.counts,(1,2,0))
        self.assertEqual(lost.counts,(0,1,0))
        self.assertEqual(empty.counts,(0,0,0))
        self.assertEqual((full.total,lost.total,empty.total),(2,1,0))
        self.assertEqual(views(rows),views(reversed(rows+rows)))
        self.assertEqual(views([(sig('a'),None)])[0].counts,(0,))

    def test_distinct_types_and_cap(self):
        rows = [(sig('a',k),(k,'1')) for k in ('Machine','User')]
        self.assertEqual(views(rows)[0].total,2)
        rows = [(sig('a'),('User',str(k))) for k in range(4)]
        self.assertEqual(views(rows)[0].features(),((),3,(1,),(3,)))
        self.assertEqual(views(rows)[0],views(rows)[1])

    def test_invalid_inputs(self):
        for rows in ([],[(sig('a'),('File','1'))],[(sig('a'),('User','  '))],
                     [(('x',),None)]):
            with self.assertRaises(ValueError):
                views(rows)
        s = Shape((sig('a'),),1,(1,))
        for examples in ([],[(s,True)],[(s,-1)],[(s,2)]):
            with self.assertRaises(ValueError):
                Profile(examples)
        model = Profile([(s,0)])
        for counts in ((),(True,),(-1,),(4,),(0,0)):
            with self.assertRaises(ValueError):
                model.guarded(s._replace(counts=counts),max_missing=None)
        for k in (-1,True,'0'):
            with self.assertRaises(ValueError):
                model.guarded(s,max_missing=k)

    def test_fallback_and_exact_support(self):
        a,b = [Shape((sig('a'),),k,(k,)) for k in (1,2)]
        model = Profile([(a,0)]*19+[(b,1)]*20)
        self.assertEqual(model.rates(a)[3],(20,39,False))
        self.assertEqual(model.rates(b)[3],(20,20,True))
        self.assertEqual(model.guarded(b,max_missing=0),TP_ONLY)
        self.assertEqual(model.guarded(b,max_missing=1),BOTH)
        unknown = b._replace(signature=(sig('other'),))
        self.assertEqual(model.rates(unknown),((20,39,False),)*4)
        self.assertEqual(model.guarded(unknown,max_missing=None),BOTH)
        self.assertEqual([verdict(n,20) for n in (1,2,18,19)],
                         [BP_ONLY,BOTH,BOTH,TP_ONLY])

    def test_all_upward_completions_in_three_dimensions(self):
        def shape(c):
            return Shape(tuple(map(sig,'abc')),max(c),c)
        patterns = list(product(range(4),repeat=3))
        # Some patterns are seen 20 times, some are rare and others unseen.
        model = Profile((shape(c),i%2) for i,c in enumerate(patterns)
                        for _ in range((20,20,19,0,20)[i%5]))
        for c,bound in product(patterns,(0,1,2,3,None)):
            mask = 0
            for d in patterns:
                match = all(0<=y-x<=(3 if bound is None else bound)
                            for x,y in zip(c,d,strict=True))
                self.assertEqual(contains(c,d,bound),match)
                if match:
                    mask |= verdict(*model.rates(shape(d))[3][:2])
            self.assertEqual(model.guarded(shape(c),max_missing=bound),mask)

    def test_no_fallback_if_every_completion_supported(self):
        patterns = [Shape((sig('a'),),k,(k,)) for k in range(4)]
        m = Profile([(s,int(s.total>=2)) for s in patterns]*20)
        self.assertEqual(m.guarded(patterns[2],max_missing=None),TP_ONLY)
        self.assertEqual(m.guarded(patterns[0],max_missing=1),BP_ONLY)
        self.assertEqual(m.guarded(patterns[1],max_missing=1),BOTH)
