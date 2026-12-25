"""Tests for causal routing, frozen records and receipt accounting."""
from collections import Counter
import unittest

import score153 as a
from capture153 import server, conditional
from phase_request_history import ALL


MODEL = ([{(0,):(0,0,20,0,0,0), (1,):(0,0,0,0,20,0)}]+[{} for _ in range(5)],530000), {}


class Routing(unittest.TestCase):
    def test_choice_missing_foreign_no_link(self):
        self.assertEqual(a.choose((2,4), 1, 9),
                         dict(key=4, union=6, wrong10=2, swapped=2, missing10=6))
        self.assertEqual(a.choose((2,4), 1, 10)['wrong10'],4)
        self.assertEqual(a.choose((2,4), None, 9)['key'], 6)
        self.assertEqual(a.choose((2,4,None), None, 9)['key'], ALL)
        with self.assertRaises((ValueError, AssertionError, RuntimeError)):
            a.choose((0,2),1,0)

    def test_first_alias_and_group_rotation(self):
        rows = [(0,('x','a',(0,1),'GET'),('a',200)),
                (1,('y','a',(0,1),'GET'),('b',200)),
                (1,('z','b',(0,1),'GET'),('c',200)),
                (2,('w','c',(0,1),'GET'),('c',200))]
        out = server(rows,[False]*4, MODEL)
        self.assertEqual(out, server(rows,[False]*4,MODEL,True))
        self.assertEqual([x[-1] for x in out],[None,0,None,0])
        self.assertEqual([x[:2] for x in out],[[63,63],[4,63],[4,63],[4,63]])
        self.assertEqual(server(rows,[True]*4,MODEL)[3],[63,63,0])

    def test_no_current_status_or_future_return(self):
        lead = [('begin',('GET',0,0,200)),('return',(0,200))]
        for code in (200, 409):
            calls = lead+[('begin',('POST',0,0,code)),('return',(1,code))]
            self.assertEqual(conditional(calls, (False,False), MODEL),[[63,63],[16,63]])
            self.assertEqual(conditional(calls, (False,True), MODEL, 1),[[63,63],[16,63]])

    def test_pair_exclusion_and_ambiguity_can_overlap(self):
        c = Counter()
        a.pair_count(c,4,1,6)
        a.pair_count(c,4,1,16)
        self.assertEqual(c, dict(n=2,right=1,excluded=1,ambiguous=1))

    def test_change_accounting(self):
        c = Counter()
        for old,new in ((3,2),(3,3),(1,63),(1,2)):
            a.compare(c,1,old,new)
        self.assertEqual((c['same'],c['expanded'],c['narrowed'],c['conflicting']),(1,1,1,1))
        self.assertEqual((c['gained'],c['rescued'],c['lost']),(2,2,0))

    def test_frozen_partitions(self):
        d = a.read('score153')
        self.assertIsNone(d['receiver_time'])
        self.assertIsNone(d['corporate_validation'])
        for group,n in [('r04',27689), ('two',4648), ('one',1440)]:
            for mode in a.a.MODES:
                head = f'{group}/{mode}/key/'
                total = d['groups'][head+'all']
                self.assertEqual(total['n'],n)
                for k,v in total.items():
                    self.assertEqual(v,sum(c[k] for key,c in d['runs'].items() if key.startswith(head)))
                    self.assertEqual(v,sum(d['groups'].get(head+f'q{i}',{}).get(k,0) for i in range(6)))
                    if group!='r04':
                        for left,right in [('known','unseen'),('edge','outside'),('tied','gap')]:
                            self.assertEqual(v,sum(d['groups'].get(head+part,{}).get(k,0)
                                                   for part in (left,right)))


if __name__ == '__main__':
    unittest.main()
