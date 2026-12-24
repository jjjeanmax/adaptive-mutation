"""Synthetic checks of retrospective role compatibility. No archived operations."""
import itertools
import unittest

from ownership108 import compatibility, pairs, Read, reads


def event(t, code=200, target='A', size=100):
    return dict(source='http', occurred_s=t, received_s=t, method='GET', target=target,
                status=code, bytes=size, path='placeholder')


def client(t, actor='legit', code=200):
    return dict(time_s=t, actor=actor, status=code)


class Compatibility(unittest.TestCase):
    def test_interleaving_and_uncertain_permutation(self):
        es = {3:event(.1), 7:event(.11), 9:event(.16)}
        replies = [client(.12),client(.13,'agent'),client(.17,'agent')]
        self.assertEqual(compatibility(es,replies),
                         {3:('ambiguous',None),7:('ambiguous',None),9:('agent',.17)})

    def test_distinct_status_on_one_return_pins_both_roles(self):
        es = {0:event(.11,201),1:event(.12)}
        self.assertEqual(compatibility(es,[client(.13),client(.14,'agent',201)]),
                         {0:('agent',.13),1:('legit',.13)})

    def test_future_role_not_assigned_early_and_inner_service_excluded(self):
        row = dict(run_id='a',events=[event(.1,target='peer'),event(.19),event(.201),event(24.)],
                   clients=[client(.2,'agent'),client(.22),client(24.01)],
                   truth=[dict(time_s=.01,state=0),dict(time_s=.2,state=5)])
        left,right = reads(row)
        self.assertEqual((left.event,left.role,left.phase,left.cut_ns),(1,'agent',0,200000000))
        self.assertFalse(left.known_by_cut or left.returned_by_cut)
        self.assertEqual((right.event,right.phase,right.cut_ns),(2,5,250000000))
        self.assertTrue(right.known_by_cut and right.returned_by_cut)
        row['clients'][0]['time_s'] = .199
        row['events'][2] = event(.2)
        self.assertEqual(reads(row)[1].cut_ns,250000000)

    def test_incomplete_or_impossible_correlation(self):
        for replies in ([],[client(.1)],[client(.11,code=404)],[client(.12,'other')]):
            with self.assertRaises(ValueError):
                compatibility({2:event(.1)},replies)

    def test_pairs_disjoint_scoped_and_exact_size(self):
        def read(i,role,phase,stream='a',size=100):
            return Read(stream,i,role,phase,200_000_000,True,('A','p','GET',200,size),True)
        rows = [read(0,'legit',0),read(1,'legit',0),read(2,'agent',5,'b'),
                read(3,'agent',5,size=101),read(4,'ambiguous',5),read(5,'agent',5)]
        self.assertEqual(pairs(rows),[(rows[0],rows[5])])
        self.assertFalse(pairs(rows,5,5))

    def test_against_all_return_permutations(self):
        # Independent oracle assigning each server response to one return.
        # Fit inside (previous return by same actor, current return).
        for stamps in itertools.combinations(range(6),3):
            returns = sorted(set(range(6))-set(stamps))
            for sequence in itertools.product(('agent','legit'),repeat=3):
                clients = [client(t,a) for t,a in zip(returns,sequence)]
                events = {i:event(t) for i,t in enumerate(stamps)}
                allowed = []
                for order in itertools.permutations(events):
                    last = {}
                    assignment = {}
                    for i,c in zip(order,clients):
                        role = c['actor']
                        if not last.get(role,-1)<stamps[i]<c['time_s']:
                            break
                        assignment[i] = role
                        last[role] = c['time_s']
                    else:
                        allowed.append(assignment)
                if allowed:
                    result = compatibility(events,clients)
                    for i in events:
                        roles = {a[i] for a in allowed}
                        predicted = next(iter(roles)) if len(roles)==1 else 'ambiguous'
                        self.assertEqual(result[i][0],predicted)
                else:
                    with self.assertRaises(ValueError):
                        compatibility(events,clients)


if __name__ == '__main__':
    unittest.main()
