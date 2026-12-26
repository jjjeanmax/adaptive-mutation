"""Synthetic checks of issuer-time inputs and archived totals."""
import json
import unittest

import edges176 as x


def row(t,method,service,old='k',new='k'):
    return dict(received_s=t,method=method,target=service,
                server_session_before_id=old,server_session_after_id=new)


class PairTests(unittest.TestCase):
    def test_strictly_prior_and_latest(self):
        a,b = row(1,'GET',1),row(1,'POST',2)
        self.assertEqual(x.pairs([a,b]),[])
        self.assertEqual(x.pairs([a,row(2,'GET',2),row(3,'POST',2)]),[])
        self.assertEqual(x.pairs([row(1,'GET',1),row(2,'POST',2,'x','x')]),[])

    def test_closure_changes_key_only_for_later_pairs(self):
        a = row(1,'GET',1,'k','m')
        for end in ('m','z'):
            self.assertEqual(x.pairs([a,row(2,'POST',2,'m',end)]),[(1,(0,),(0,))])
        with self.assertRaises(ValueError):
            x.pairs([a,row(2,'POST',2)])
        with self.assertRaises(ValueError):
            x.pairs([row(2,'GET',1),row(1,'POST',2)])

    def test_no_privileged_order(self):
        a,b,c = row(1,'GET',1),row(1,'GET',2),row(2,'POST',2)
        self.assertEqual(x.pairs([a,b,c]),[(2,(0,1),(0,))])
        self.assertEqual(x.pairs([b,a,c]),[(2,(0,1),(1,))])
        self.assertEqual(x.pairs([a,a,c]),[(2,(0,1),(0,1))])

    def test_overlap_cost(self):
        out = x.shared({'a':{0:2,2:4},'b':{2:1},'c':{0:9,2:1}})
        self.assertEqual(out,dict(cells=3,mixed=2,q0=11,q2=5,min_errors=3))

    def test_aggregate(self):
        out = json.loads((x.HERE/'edges176.json').read_bytes())
        self.assertEqual(out['archive'],x.s.b.ARCHIVE)
        self.assertEqual(sum(r['total'] for r in out['current'].values()),6088)
        self.assertEqual([out['current'][q]['any_previous'] for q in x.PHASES],[1037,0,26,0,0,0])
        self.assertEqual([out['current'][q]['every_previous'] for q in x.PHASES],[1037,0,23,0,0,0])
        self.assertEqual(out['previous']['current_q2']['total'],29)
        self.assertEqual(out['transition']['tied'],25)
        self.assertEqual(out['overlap']['multiplicity_gap_ns']['min_errors'],2)
        self.assertEqual(out['current']['q0']['retained'],61)
        self.assertEqual(out['current']['q2']['retained'],26)
        self.assertIsNone(out['independent_validation'])


if __name__=='__main__':
    unittest.main()
