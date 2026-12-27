from collections import Counter
from itertools import product
import json
import unittest

import bounds224 as b
import score224d as d
from score224d import c, s, frozen
from phase_request_set_expansion import Expansion, fixed
from phase_request_set_refine import RefinedPhase


class AssignmentAudit(unittest.TestCase):
    def events(self):
        return {0:dict(received_s=1,status=200),1:dict(received_s=2,status=200)}

    def clients(self):
        return [dict(actor='legit',time_s=3,status=200),dict(actor='agent',time_s=4,status=200)]

    def test_equal_completions_are_coupled(self):
        self.assertEqual(list(b.blocks(self.events(),self.clients())),
                         [((0,1),((0,1),(1,0)))])
        group = [((0,1),((0,4),(4,0)))]
        r = b.extrema([],group,[1,1])
        self.assertEqual(r[0][0],[1,1,0])
        self.assertEqual(r[4][3],[1,0,1])
        self.assertEqual(d.changes([],group,[1,1],[63,63])['max_added'],1)

    def test_code_and_order_can_resolve(self):
        events,clients = self.events(),self.clients()
        events[0]['status'] = clients[1]['status'] = 409
        self.assertEqual(list(b.blocks(events,clients)),[((0,1),((1,0),))])
        clients = self.clients()
        clients[0]['time_s'] = 1.5
        self.assertEqual(list(b.blocks(self.events(),clients)),
                         [((0,),((0,),)),((1,),((1,),))])

    def test_ties_or_incomplete_blocks_rejected(self):
        replies = self.clients()
        replies[0]['time_s'] = 2
        for clients in (replies,self.clients()[:1],self.clients()*2,[]):
            with self.assertRaises(ValueError):
                list(b.blocks(self.events(),clients))

    def test_extrema_by_brute_force(self):
        coupled = [((0,1),((0,1),(1,0))),((2,3),((2,0),(0,3))),((4,),((0,),(2,)))]
        known = [(5,0)]
        for outputs in ((1,2,4,8,2,1),(1,2,3,7,63,1),(7,1,1,63,2,63)):
            lo = b.extrema(known,coupled,outputs)
            all_values = [[] for _ in range(6)]
            for a,x,y in product(*(v for _,v in coupled)):
                labels = (*a,*x,*y,0)
                for q in range(6):
                    masks = [v for k,v in zip(labels,outputs) if k==q]
                    good = sum(m==1<<q for m in masks)
                    bad = sum(not m&(1<<q) for m in masks)
                    all_values[q].append((5*good-4*len(masks),len(masks)-20*bad,len(masks)))
            for q,v in enumerate(all_values):
                for i,series in enumerate(zip(*v)):
                    self.assertEqual(b.objective(lo[q][2*i],2*i),min(series))
                    self.assertEqual(b.objective(lo[q][2*i+1],2*i+1),-max(series))
                self.assertEqual(b.robust(lo[q]),all(min(vals[:2])>=0 for vals in v))

    def test_exact_joint_threshold_edges(self):
        self.assertTrue(b.robust([[20,16,1]]*6))
        self.assertFalse(b.robust([[20,15,1]]*6))
        self.assertTrue(b.impossible([[20,16,2]]*6))
        self.assertFalse(b.impossible([[20,16,1]]*6))

    def test_family_votes_are_not_repeated_rows(self):
        row = (1,(63,1,1),{1})
        self.assertEqual(frozen.eligible([row]*8)[0],[])
        pair = [row,(2,row[1],{1})]
        self.assertEqual(frozen.eligible(pair)[0],[row[1]])
        self.assertEqual(frozen.eligible(pair+[(1,row[1],{1,2})])[0],[])
        self.assertEqual(frozen.possible([(2,1)],[((0,1),((0,1),(1,0)))],3),
                         [{1,2},{1,2},{2}])

    def test_greedy_addition_is_necessary_on_a_small_example(self):
        counts = {(1,1,2):Counter({('m',0):19,('m',1):2}),
                  (2,1,2):Counter({('m',1):18,('m',0):1})}
        m = Expansion(s.sealed.b.grow(counts,['m']))
        self.assertEqual(m.apply((1,1,2)),3)
        self.assertEqual(m.apply((2,1,2)),2)

    def test_training_membership_uses_all_possible_histories(self):
        x,y = (1,),(2,)
        self.assertEqual(c.novelty({(x,None)},set()),0)
        self.assertEqual(c.novelty({(x,None),(None,y)},{x}),1)
        self.assertEqual(c.novelty({(None,x),(x,x)},{x}),2)
        self.assertEqual(c.novelty(set(),{x}),3)

    def test_serial_and_service_alias_symmetry(self):
        predictors = (c.HandlerPhase(json.loads(c.short.MODEL.read_bytes())),*c.models())
        def simulate(lane,service,code):
            tracker = c.OrderHistory()
            votes = []
            for i in range(49):
                opts = tracker.begin(i*2,'GET',service+i%3,1+i%2)
                votes.append(fixed(opts,1+i%2,predictors))
                tracker.closed(200 if i<48 else code)
                tracker.returned(i*2+1,(i%3==0)^lane,200 if i<48 else code)
            self.assertIsNone(tracker.reason)
            return votes
        self.assertEqual(simulate(1,17,404),simulate(0,218,200))

    def test_frozen_predictions_match_serving_code(self):
        doc = json.loads(frozen.SEAL.read_bytes())
        self.assertEqual(verify(doc),d.LOCK)
        short = json.loads(c.short.MODEL.read_bytes())
        long = json.loads(c.MODEL.read_bytes())
        phase = RefinedPhase(short,long,doc['allowed'],'supported')
        rows = c.decode(json.loads(c.SEAL.read_bytes())['jobs']['test/0/clean'])
        base = c.HandlerPhase(short)
        self.assertEqual(c.novelty(set(),set()),3)
        self.assertTrue(all(1<=x<=63 for row in rows for x in row[:-1]))
        jobs = s.sealed.decode(doc['jobs']['test/0/clean'])
        self.assertEqual(phase.allowed,frozenset(map(tuple,doc['allowed'])))
        for row,answer in zip(rows,jobs,strict=True):
            self.assertEqual(frozen.refine(row[:6:2],phase.allowed)[2],answer[2])
        for i in range(55):
            method,svc,kind = 'GET',i%3,i%7
            current = phase.begin(2*i,method,svc,kind)
            self.assertEqual(current[1],base.begin(2*i,method,svc,kind)[1])
            for t in (phase.tracker,base.tracker):
                self.assertTrue(t.closed(200))
                self.assertTrue(t.returned(2*i+1,i%2,200))


def verify(doc):
    return s.verify_or_write(frozen.SEAL,doc,False)


if __name__=='__main__':
    unittest.main()
