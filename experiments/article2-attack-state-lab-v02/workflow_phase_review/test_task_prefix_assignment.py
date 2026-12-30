"""Synthetic causality and retraction tests, not external incident evidence."""
from dataclasses import replace
from itertools import product, permutations
import json
import unittest

from . import task_prefix_assignment as p
from . import task_shared_assignment as s
from .task_cohort import events
from .test_task_cohort import KEY, OTHER, SOURCES, paired, find, token_claim
from .test_task_shared_assignment import BOOK, USES, JOBS, VIEWS, BAD, report


def prefix(channels=VIEWS, journal=None, policy='channels', domains=s.SINGLE):
    return p.PrefixObserver(BOOK,channels,2,SOURCES,journal or s.Journal(),30,
                            policy=policy,domains=domains)


def fields(i, phase='q3'):
    b = paired(phase,key=JOBS[i].key)
    for src in ('dispatch','process','orders','anchors'):
        find(b,src)['items'] = []
    return b


def feed(at, records):
    return events([(at,json.dumps(e)) for e in records],SOURCES)


def step(observer, i, tick, *, records=None, use=None, slot=None, phase='q3'):
    receipt = replace(USES[i],received=tick-1) if use is None else use
    spends = () if slot is None else (p.Spend(receipt,slot,tick-1),)
    group = fields(i,phase) if records is None else records
    return observer.advance(tick,feed(tick-1,group),(receipt,),spends)


def phases(snap):
    assert not any(a['automatic_defender_action_authorized'] for a in snap.answers)
    return [a['phases'] for a in snap.answers]


class Prefix(unittest.TestCase):
    def test_projection_before_matching_all_subsets_and_worlds(self):
        graphs = [tuple(frozenset(v for i,v in enumerate('ab') if mask>>i&1)
                        for mask in pair) for pair in product(range(4),repeat=2)]
        n = 0
        for worlds in product(graphs,repeat=2):
            for ids in ((0,), (1,), (0,1)):
                assignments = [a for w in worlds for a in permutations('ab',len(ids))
                               if all(v in w[i] for i,v in zip(ids,a))]
                expected = {} if assignments else None
                for i,row in zip(ids,zip(*assignments)):
                    if len(set(row)) == 1:
                        expected[JOBS[i].key] = 'ticket' if row[0]=='a' else 'case'
                keys = [JOBS[i].key for i in ids]
                self.assertEqual(p.prefix_roles(BOOK,worlds,keys,{},'channels'),expected)
                n += 1
        self.assertEqual(n,768)

    def test_cancelled_neighbour(self):
        o = prefix(tuple(report(src,('ab','a')) for src in s.CHANNELS))
        self.assertEqual(phases(step(o,0,10))[0],['q0','q3'])
        self.assertEqual(phases(o.advance(11))[0],['q0','q3'])
        self.assertEqual(phases(step(o,1,16)),[['q3'],['q0']])

    def test_both_orders_and_all_roles(self):
        for phase in p.PHASES[1:]:
            for i in (0,1):
                o = prefix()
                a = step(o,i,10,phase=phase)
                self.assertEqual(phases(a)[i],[['q0'],[phase]][i])
                self.assertFalse(a.answers[1-i]['assignment_applied'])
                b = step(o,1-i,14,phase=phase)
                self.assertEqual(phases(b),[['q0'],[phase]])
                self.assertEqual(b.answers[i]['valid_until_ns'],a.answers[i]['valid_until_ns'])

    def test_peer_arrival_after_first_receipt(self):
        for source in ('owner','runtime','returned','queue'):
            o = prefix()
            first = step(o,0,10)
            stop = o.advance(12,feed(11,[token_claim(source)]))
            self.assertEqual(phases(first)[0],['q0'])
            self.assertEqual(stop.retracted,(KEY,))
            self.assertTrue(stop.stopped)
            self.assertEqual(phases(o.advance(15)),[list(p.PHASES)]*2)

    def test_same_service_id_is_a_veto(self):
        o = prefix()
        step(o,0,10)
        b = fields(1)
        for src in ('client','service','returned','sink','audit'):
            for item in find(b,src)['items']:
                item['id'] = find(fields(0),src)['items'][0]['id']
        late = step(o,1,15,records=b)
        self.assertEqual(late.retracted,(KEY,))
        self.assertFalse(any(x['assignment_applied'] for x in late.answers))

    def test_expiry_duplicate_replacement_and_contradiction(self):
        for change in (dict(revision='other'),dict(received=10,used=1),dict(received=8),
                       dict(job=replace(JOBS[1],receiver='wrong')),dict(job=JOBS[0])):
            o = prefix()
            step(o,0,10)
            use = replace(replace(USES[1],received=12),**change)
            self.assertEqual(step(o,1,15,use=use).retracted,(KEY,))
        o = prefix()
        step(o,0,10)
        self.assertEqual(o.advance(30).retracted,(KEY,))

    def test_incomplete_prefix_and_reused_release(self):
        journal = s.Journal()
        o = prefix(journal=journal)
        group = fields(0)
        first = o.advance(10,feed(9,group[:-1]),(USES[0],))
        self.assertFalse(first.answers[0]['assignment_applied'])
        second = o.advance(15,feed(14,group[-1:]))
        self.assertEqual(phases(second)[0],['q0'])
        with self.assertRaises(ValueError):
            prefix(journal=journal)

    def test_owner_divergence_and_wrong_owner(self):
        for policy, slots, expected in (('owner','ab',[['q0'],['q3']]),
                                       ('either','ab',[['q0','q3']]*2),
                                       ('either','ba',[['q3'],['q0']])):
            o = prefix(BAD,policy=policy)
            step(o,0,10,slot=slots[0])
            self.assertEqual(phases(step(o,1,14,slot=slots[1])),expected)
        for policy,answer in (('owner',['q3']),('direct',['q0','q3'])):
            o = prefix(policy=policy)
            step(o,0,10,slot='a')
            self.assertEqual(phases(step(o,1,14))[1],answer)

    def test_spent_slot_and_tardy_consumption(self):
        o = prefix(policy='owner')
        step(o,0,10,slot='a')
        self.assertEqual(step(o,1,14,slot='a').retracted,(KEY,))
        for spent in (p.Spend(USES[0],'a',10),p.Spend(USES[0],'a',2),
                      p.Spend(USES[0],'unknown',9)):
            o = prefix(policy='owner')
            self.assertTrue(o.advance(10,feed(9,fields(0)),(USES[0],),(spent,)).stopped)

    def test_receiver_never_restores_prior_snapshot(self):
        o, r = prefix(),p.Receiver(BOOK)
        a = step(o,0,10)
        self.assertTrue(r.install(a,12))
        self.assertEqual(r.phase(KEY,13),'q0')
        b = o.advance(15,revoked=True)
        self.assertFalse(r.install(b,16))
        self.assertIsNone(r.phase(KEY,16))
        self.assertFalse(r.install(a,17))
        self.assertTrue(r.closed)
        self.assertIsNone(r.phase(KEY,17))
        r2 = p.Receiver(BOOK)
        r2.install(a,30)
        self.assertIsNone(r2.phase(KEY,30))

    def test_consumed_even_without_service_evidence(self):
        views = tuple(report(k, ('a','a')) for k in s.CHANNELS)
        o = prefix(views)
        self.assertEqual(phases(step(o,0,10))[0],['q0'])
        bad = o.advance(13,uses=(replace(USES[1],received=12),))
        self.assertEqual(bad.retracted,(KEY,))
        self.assertTrue(bad.stopped)

    def test_owner_first_and_different_receipt_times(self):
        o = prefix(policy='owner')
        early = o.advance(7,spends=(p.Spend(USES[0],'a',5),))
        self.assertIsNone(early.stopped)
        self.assertFalse(any(x['assignment_applied'] for x in early.answers))
        self.assertEqual(phases(step(o,0,10))[0],['q0'])
        o = prefix(policy='owner')
        o.advance(7,spends=(p.Spend(USES[0],'a',5),))
        self.assertTrue(step(o,0,10,use=replace(USES[0],used=4,received=9)).stopped)

    def test_nonmonotone_receiver_fails_closed(self):
        o = prefix()
        r = p.Receiver(BOOK)
        a = step(o,0,10)
        self.assertTrue(r.install(a,12))
        self.assertEqual(r.phase(KEY,19),'q0')
        with self.assertRaises(ValueError):
            r.install(a,17)
        self.assertFalse(r.install(replace(a,tick=9,serial=2),20))
        self.assertTrue(r.closed)
        self.assertIsNone(r.phase(KEY,20))

    def test_atomic_validation_of_whole_message(self):
        r = p.Receiver(BOOK)
        a = step(prefix(),0,10)
        bad = replace(a,answers=(a.answers[0],dict(a.answers[1],tick_ns=8)))
        self.assertFalse(r.install(bad,12))
        self.assertIsNone(r.phase(KEY,12))
