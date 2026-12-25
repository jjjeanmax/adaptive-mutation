"""Mask containment under missing request fields and trusted key changes."""
from itertools import product
import unittest

from phase_request_history import ALL
from phase_request_series import Link
from phase_request_recurrence import Receiver as Complete, Model
from phase_request_recovery import Missing, Receiver
from test_phase_request_recurrence import fitted, item, put, freq, Parent


def alternating():
    # A supported cell for every three alternating one-call methods.
    # A repeat gives q0 and a novel object gives q1 on diverse lineages.
    keys = [(((m,1,1,1),(1-m,1,1,1),(m,1,1,1)),edges)
            for m in (0,1) for edges in product((0,1), repeat=2)]
    base = Parent([{k:freq(15,10) for k in keys},{},{}],[500000]*3)
    split = {(k,r):(freq(15,0) if r else freq(0,10)) for k in keys for r in (False,True)}
    return fitted()[0], Model(base, split, 500000)


def group(obs, tick, calls, links):
    out = obs.begin(tick, calls, complete=True)
    if not obs.finish(links):
        raise AssertionError('valid group rejected')
    return out


class TestRecovery(unittest.TestCase):
    def assert_contains(self, masks, actual):
        self.assertEqual(len(masks),len(actual))
        for visible, full in zip(masks,actual):
            self.assertTrue(type(visible) is int and 0 < visible <= ALL)
            self.assertEqual(visible & full,full)

    def test_exact_on_complete_groups(self):
        for early in (False,True):
            models = fitted()
            obs = Receiver(*models,early=early)
            ref = Complete(*models)
            for t, calls, links in (
                (0,(item(0),item(1,2)),(Link('1','a'),Link('0','a'))),
                (1,(item(3,2,key='b'),item(2)),(Link('2','b'),Link('3','c'))),
                (2,(item(4,2,key='c'),),(Link('4','c'),))):
                self.assertEqual(group(obs,t,calls,links),group(ref,t,calls,links))

    def test_lost_fields_do_not_taint_peers_or_leak_future(self):
        obs = Receiver(*fitted())
        put(obs,0,item(0),item(1,key='other'))
        out = group(obs,1,(Missing('2','a'),item(3,2),item(4,2,key='other')),
                    (Link('3','a'),Link('4','other'),Link('2','b')))
        self.assertEqual(out,(ALL,2,2))
        self.assertEqual(put(obs,2,item(5,2,key='other')),(1,))

    def test_all_substitutions_preserve_answers_across_rotation(self):
        models = alternating()
        for early,reverse in product((False,True),repeat=2):
            run = Receiver(*models,early=early)
            hidden = Missing('0','a')
            peer = item(1,2,key='b')
            order = slice(None,None,-1 if reverse else 1)
            links = (Link('0','b'),Link('1','c'))[order]
            first = group(run,0,(hidden,peer)[order],links)
            self.assertEqual(first[1 if reverse else 0],ALL)
            tail = [item(j,1+j%2,0 if j!=6 else 3,('GET','POST')[j%2],'c')
                    for j in range(2,10)]
            observed = [put(run,j,x)[0] for j,x in enumerate(tail,1)]
            self.assertEqual(observed[-1],1)
            # Object (1,3) may have been seen only in the omitted record.
            self.assertEqual(observed[4] & 3,3)
            for h,o,m in product((1,2,3),(0,3),('GET','POST')):
                ref = Complete(*models)
                initial = group(ref,0,(item(0,h,o,m),peer)[order],links)
                self.assert_contains(first,initial)
                self.assert_contains(observed,[put(ref,j,x)[0] for j,x in enumerate(tail,1)])

    def test_all_one_method_does_not_invent_unique_phase(self):
        obs = Receiver(*alternating())
        group(obs,0,(Missing('0','a'),),(Link('0','a'),))
        for t in range(1,10):
            self.assertEqual(put(obs,t,item(t)),(ALL,))

    def test_incomplete_or_duplicate_records_disallow_continuation(self):
        for calls,complete in (((Missing('0','a'),),False),
                               ((Missing('0','a'),item(0)),True),
                               ((Missing('0','a'),Missing('1','a'),item(2)),True),
                               ((Missing('', 'a'),),True),
                               ((Missing('0', None),),True)):
            obs = Receiver(*fitted())
            self.assertEqual(obs.begin(0,calls,complete=complete),(ALL,)*len(calls))
            self.assertFalse(obs.valid)
            self.assertEqual(obs.begin(1,(item(5,2),),complete=True),(ALL,))

    def test_bad_links_or_retired_key_stop(self):
        for links in ((),(Link('0','b'),Link('1','a')),
                      (Link('0','c'),Link('1','c'))):
            obs = Receiver(*fitted())
            obs.begin(0,(Missing('0','a'),item(1,key='b')),complete=True)
            self.assertFalse(obs.finish(links))
            self.assertFalse(obs.valid)
        obs = Receiver(*fitted())
        group(obs,0,(Missing('0','a'),),(Link('0','b'),))
        self.assertEqual(obs.begin(1,(item(1),),complete=True),(ALL,))
        self.assertFalse(obs.valid)

    def test_one_change_must_include_possible_deeper_matches_and_fallback(self):
        # The intact suffix GET(1), POST(2), POST(3) admits a one-run fallback
        # and a three-run match if the unseen method was POST on another host.
        get = (0,1,1,1)
        post = (1,1,1,1)
        both = (1,2,2,2)
        table = {((both,),()):freq(10,0),
                 ((post,get,both),(1,1)):freq(0,10)}
        models = fitted()[0], Model(Parent([table,{},{}],[500000]*3),{},500000)
        def final(obs,first):
            group(obs,0,(first,),(Link('0','a'),))
            put(obs,1,item(1))
            put(obs,2,item(2,2,method='POST'))
            return put(obs,3,item(3,3,method='POST'))[0]
        self.assertEqual(final(Complete(*models),item(0)),1)
        self.assertEqual(final(Complete(*models),item(0,2,method='POST')),2)
        self.assertEqual(final(Receiver(*models),Missing('0','a')),3)
        self.assertEqual(final(Receiver(*models,early=False),Missing('0','a')),ALL)

    def test_two_changes_with_shorter_match_permit_early_answer(self):
        short = (((1,1,1,1),(0,1,1,1)),(1,))
        parent = Parent([{short:freq(0,10)},{},{}],[500000]*3)
        models = fitted()[0], Model(parent,{},500000)
        for early in (True,False):
            obs = Receiver(*models,early=early)
            group(obs,0,(Missing('0','a'),),(Link('0','a'),))
            put(obs,1,item(1))
            put(obs,2,item(2,2,method='POST'))
            self.assertEqual(put(obs,3,item(3)),(2 if early else ALL,))

    def test_two_ambiguous_orders_and_a_second_gap(self):
        models = alternating()
        for reverse in (False,True):
            order = slice(None,None,-1 if reverse else 1)
            rec = Receiver(*models)
            full = Complete(*models)
            for i in (0,2):
                calls = (item(i),item(i+1,2,method='POST'))
                links = (Link(str(i),'a'),Link(str(i+1),'a'))
                masked = (Missing(str(i),'a'),calls[1])
                self.assert_contains(group(rec,i,masked[order],links[::-1]),
                                     group(full,i,calls[order],links))
            for j in range(4,11):
                call = item(j,1+j%2,method=('GET','POST')[j%2])
                seen = put(rec,j,call)
                self.assert_contains(seen,put(full,j,call))
            self.assertEqual(seen,(1,))
