"""251Б. Воспроизведение малых случаев без исходных документов."""
from hashlib import sha256
from itertools import permutations, product
import json
import unittest

import scope251b as p


def brute(edges, keys):
    free = [set(keys)-set(x) for x in permutations(keys,len(edges))
            if all(g in edge for g,edge in zip(x,edges))]
    return (set.union(*free),set.intersection(*free)) if free else None


def approval(t, ref, kind):
    return p.data.Event(t,ref,p.KINDS[kind]+' FINAL_APPROVED by TEST',
                        'STAFF MEMBER','TEST')


def request(t, ref):
    return p.data.Event(t,ref,p.USE,'SYSTEM','TEST')


class Matching(unittest.TestCase):
    def test_all_graphs_through_four_grants_three_requests(self):
        for size in range(5):
            keys = tuple(range(size))
            variants = [{i for i in keys if (mask>>i)&1} for mask in range(1<<size)]
            for count in range(4):
                for edges in product(variants,repeat=count):
                    self.assertEqual(p.free_sets(edges,keys),brute(edges,keys),edges)

    def test_conditional_and_certain(self):
        scope = {'a'}
        self.assertEqual(p.select(p.free_sets([{'a','b'}],('a','b')),scope),
                         p.Decision('a','conditional'))
        self.assertEqual(p.select(p.free_sets([{'b'}],('a','b')),scope),
                         p.Decision('a','certain'))
        self.assertEqual(p.select(p.free_sets([{'a'}],('a','b')),scope),
                         p.Decision(None,'empty'))
        self.assertIsNone(p.free_sets([{'a'},{'a'}],('a','b')))

    def test_prior_before_any_usable_approval(self):
        self.assertIsNone(p.available({'a':(2,0)},{'r':1},{},'none'))
        self.assertIsNone(p.available({'a':(1,0),'b':(2,1)},{'r':2},{},'none'))


class Prefix(unittest.TestCase):
    def setUp(self):
        self.stream = [approval(1,'a',1),approval(2,'b',0),
                       request(3,'first'),request(5,'second')]
        self.kinds = {'first':0,'second':1}
        self.note = p.Notice(3,'first',0,'b')

    def last(self, at):
        delayed = self.note._replace(at=at)
        return list(p.forecast(self.stream,self.kinds,[self.note],[delayed]))[-1][1]

    def test_new_info_helps_only_after_availability(self):
        x = self.last(4)
        self.assertEqual(x['last_any'].key,'b')
        self.assertEqual(x['last_scoped'].key,'a')
        self.assertEqual(x['strict_scoped_none'],p.Decision(None,'conditional'))
        self.assertEqual(x[p.MAIN],p.Decision('a','certain'))
        self.assertEqual(x['strict_scoped_link_on_handling'].key,'a')
        for at in (5,6,700):
            self.assertIsNone(self.last(at)['strict_scoped_link_on_handling'].key)

    def test_same_kind_still_needs_exact_link(self):
        self.stream[1] = approval(2,'b',1)
        self.kinds['first'] = 1
        self.note = self.note._replace(kind=1)
        x = self.last(5)
        self.assertEqual(x['strict_scoped_kind_on_request'].status,'multiple')
        self.assertEqual(x[p.MAIN].key,'a')

    def test_future_or_same_second_does_not_change_prefix(self):
        forecast = list(p.forecast(self.stream,self.kinds,[self.note],[]))
        variant = self.stream + [approval(5,'c',1),approval(6,'d',0),request(7,'third')]
        extra = p.Notice(5,'second',1,'a')
        more = list(p.forecast(variant,dict(self.kinds,third=0),[self.note,extra],[]))
        self.assertEqual(forecast,more[:2])
        self.assertEqual(more[-1][1][p.MAIN].status,'inconsistent')

    def test_sibling_order_has_no_effect(self):
        a,b = request(4,'first'),request(4,'second')
        self.kinds['first'] = 1
        note = self.note._replace(at=4)
        def trial(pair):
            return {e.ref:d for e,d,_,_ in p.forecast(self.stream[:2]+pair,
                                                        self.kinds,[note],[])}
        self.assertEqual(trial([a,b]),trial([b,a]))

    def test_hidden_link_and_different_document_are_independent(self):
        early = p.Notice(3,'first',0,None)
        results = list(p.forecast(self.stream,self.kinds,[early],[]))
        _, latest, _, _ = results[-1]
        self.assertIsNone(latest[p.MAIN].key)
        self.assertEqual(latest['strict_scoped_kind_on_request'].key,'a')


class Counts(unittest.TestCase):
    def test_frozen_plan_and_pairs(self):
        d = json.loads((p.HERE/'score251b.json').read_bytes())
        self.assertEqual(sha256((p.HERE/'PLAN251B.md').read_bytes()).hexdigest(),d['plan'])
        self.assertEqual(d['plan'],p.PLAN)
        self.assertEqual(d['reference'],d['distinct'])
        self.assertEqual(d['reference'],7526)
        for group,stats in d['stats'].items():
            self.assertEqual(len(stats),22)
            for record in stats.values():
                self.assertEqual(record['n'],sum(record.get(k,0) for k in
                                 ('no_reference','wrong','hit','unresolved')))
            for k,paired in d['paired'][group].items():
                self.assertEqual(paired['both']+paired['gain'],stats[p.MAIN].get('hit',0))
                self.assertEqual(paired['both']+paired['loss'],stats[k].get('hit',0))
        c = d['stats']['all'][p.MAIN]
        self.assertEqual((c['hit'],c.get('wrong',0),c['unresolved'],c['unverified']),
                         (7123,0,403,0))
        self.assertEqual(d['stats']['same_second'][p.MAIN]['unresolved'],34)

    def test_negative_retention_result(self):
        d = json.loads((p.HERE/'score251b.json').read_bytes())
        for part,passed in (('all',True),('multi',False)):
            for control in ('last_scoped','last_any'):
                c = d['paired'][part][control]
                self.assertEqual(100*c['both']>=95*c['prior'],passed)


if __name__=='__main__':
    unittest.main()
