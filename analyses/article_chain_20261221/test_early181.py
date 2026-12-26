"""Synthetic tests of early passive issue and per-key closure. No archive. Native path optional."""
from importlib.util import find_spec
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

LAB = Path(__file__).resolve().parents[2]/'experiments'/'article2-attack-state-lab-v02'
if str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))

import phase_request_early as early
from phase_request_frontier import ALL, Frontier, Rule, UNKNOWN, agree, decide
from phase_request_history import Query
from phase_request_recovery import Missing
from phase_request_recurrence import Model
from phase_request_resilient import Hint
from phase_request_series import Intake, Link, Model as Base
from phase_request_series_boundary import History, Model as Parent


def token(i):
    return f'{i:032x}'


def item(i, host=1, obj=3, name=0, verb='GET'):
    return Intake(Query(token(i), token(name), obj, verb), host)


def masked(x):
    return Missing(x.query.request, x.query.before)


def stream(kind=early.Stream):
    # A two-host GET run selects q1. A direct, checkable nontrivial answer.
    key = History().append(item(0)).append(item(1,2)).inputs()[0][0]
    parent = Parent([{key:(0,10,0,0,0,0)}, {}, {}], [500000]*3)
    return kind(Base([{}]*3, [500000]*3), Model(parent, {}, 500000),
                        parent, (10,)*5)


def opened(kind):
    obs = stream(kind)
    start = (item(0),)
    if obs.issue(0, start, start, complete=True) != bytes([ALL]):
        raise AssertionError('unexpected first answer')
    if not obs.finish((Link(token(0), token(0)),)):
        raise AssertionError('invalid closure')
    return obs


class Issue(unittest.TestCase):
    kind = early.Stream

    def reject(self, obs, tick, wire, observed, complete=True):
        answer = obs.issue(tick, wire, observed, complete=complete)
        self.assertTrue(answer and set(answer) == {ALL})
        self.assertFalse(obs.valid or obs.obs.model.valid)
        self.assertFalse(obs.obs.tables or obs.recent)
        self.assertIsNone(obs.pending)
        self.assertFalse(obs.finish(()))

    def test_closed_history_rotation_and_retired_key(self):
        obs = stream(self.kind)
        start = (item(0),)
        self.assertEqual(obs.issue(0, start, start, complete=True), bytes([ALL]))
        self.assertFalse(obs.obs.model.objects or obs.recent)
        self.assertTrue(obs.finish((Link(token(0), token(8)),)))
        self.assertEqual(obs.recent, {token(8):{(1,3)}})
        current = (item(1,2,name=8),)
        self.assertEqual(obs.issue(1, current, current, complete=True), bytes([2]))
        self.assertTrue(obs.finish((Link(token(1), token(8)),)))
        self.assertEqual(obs.recent[token(8)], {(1,3),(2,3)})
        retired = (item(2),)
        self.reject(obs, 2, retired, retired)

    def test_masked_repeat_uses_only_completed_visible_window(self):
        obs = opened(self.kind)
        for i, host, obj, repeated in ((1,1,3,True), (2,2,3,False), (3,1,4,False)):
            x = item(i, host, obj)
            reply = obs.issue(i, (masked(x),), (x,), complete=True)
            self.assertEqual(len(reply), 1)
            with patch.object(obs.obs,'begin',wraps=obs.obs.begin) as replay:
                self.assertTrue(obs.finish((Link(token(i),token(0)),)))
            hint, = replay.call_args.args[1]
            self.assertEqual(hint, Hint(token(i),token(0),'GET',host,repeated))
            self.assertEqual(obs.recent, {token(0):{(1,3)}})
            self.assertEqual(obs.obs.model.objects[token(0)], {(1,3)})

    def test_same_tick_no_self_confirmation_and_unordered_closure(self):
        obs = opened(self.kind)
        x, y = item(1,2,8), item(2,2,8)
        out = obs.issue(1, (x,masked(y)), (x,y), complete=True)
        self.assertEqual(out, bytes([2,2]))
        with patch.object(obs.obs,'begin',wraps=obs.obs.begin) as replay:
            self.assertTrue(obs.finish((Link(token(2),token(0)), Link(token(1),token(0)))))
        self.assertIs(replay.call_args.args[1][1].repeated, False)
        z = item(3,2,8)
        obs.issue(2, (masked(z),), (z,), complete=True)
        with patch.object(obs.obs,'begin',wraps=obs.obs.begin) as replay:
            self.assertTrue(obs.finish((Link(token(3),token(0)),)))
        self.assertIs(replay.call_args.args[1][0].repeated, True)

    def test_whole_group_checked_before_delivery(self):
        valid, other = item(1,2), item(2)
        for last, original in ((other,item(2)), (masked(other),item(3)),
                               (masked(other),item(2,name=4)), (masked(other),None),
                               (masked(other),item(2,False)), (masked(other),item(2,2,-1)),
                               (masked(other),item(2,2,3,verb='bad')),
                               (Missing(token(2),'f'*31),other)):
            self.reject(opened(self.kind), 1, (valid,last), (valid,original))

    def test_no_reissue_or_close_twice(self):
        obs = opened(self.kind)
        calls = (item(1,2),)
        self.assertEqual(obs.issue(1, calls, calls, complete=True), bytes([2]))
        self.reject(obs, 2, calls, calls)
        self.assertFalse(obs.finish((Link(token(1),token(0)),)))
        self.assertFalse(opened(self.kind).finish(()))
        old = (item(0,2),)
        self.reject(opened(self.kind), 1, old, old)

    def test_invalid_links_and_forks_revoke_tables(self):
        for links in ((), None, (Link(token(1),token(0)),)*2,
                      (Link(token(1),token(7)),Link(token(2),token(8))),
                      (Link(token(1),token(7)),Link(token(9),token(7)))):
            obs = opened(self.kind)
            pair = (item(1,2),item(2,2))
            obs.issue(1, pair, pair, complete=True)
            self.assertFalse(obs.finish(links))
            self.assertFalse(obs.valid or obs.recent or obs.obs.tables)
            self.assertFalse(obs.obs.model.valid)

    def test_tick_type_and_group_contract(self):
        x = item(1,2)
        calls = (x,)
        for bad in (-1, 0, True, 1.0, '1', 1<<64, 1<<128):
            self.reject(opened(self.kind), bad, calls, calls)
        for complete in (False, 1, 'true', None):
            self.reject(opened(self.kind), 1, calls, calls, complete)
        for wire, seen in (((),()), ([x],calls), (calls,[x]), (calls,()),
                           (calls,calls*2), (calls*2,calls*2), (None,calls)):
            self.reject(opened(self.kind), 1, wire, seen)
        triple = tuple(item(i) for i in range(1,4))
        self.reject(opened(self.kind), 1, triple, triple)

    def test_inclusive_uint64_limit(self):
        obs = opened(self.kind)
        current = (item(1,2),)
        self.assertEqual(obs.issue((1<<64)-1, current, current, complete=True), bytes([2]))
        self.assertTrue(obs.finish((Link(token(1),token(0)),)))

    def test_group_capacity_and_epoch_size(self):
        group = tuple(item(i, name=i) for i in range(4096))
        obs = stream(self.kind)
        self.assertEqual(obs.issue(0,group,group,complete=True), bytes([ALL])*4096)
        self.assertTrue(obs.valid)
        self.assertFalse(obs.finish(()))
        larger = group + (item(4096,name=4096),)
        self.reject(stream(self.kind), 0, larger, larger)
        obs = stream(self.kind)
        obs.obs.model.seen.update(map(token, range(65536)))
        x = (item(65536),)
        self.reject(obs, 1, x, x)

    def test_missing_table_invokes_original_receiver(self):
        obs = opened(self.kind)
        obs.obs.tables.clear()
        group = (item(1,2),)
        self.assertEqual(obs.issue(1,group,group,complete=True), bytes([2]))
        self.assertTrue(obs.finish((Link(token(1),token(0)),)))
        self.assertIn(token(0), obs.obs.tables)

    def test_bad_closed_key_ends_period(self):
        for bad in ('x', 'g'*32, 'F'*32, 'a'*31, '0'*33, True, 1, None):
            obs = opened(self.kind)
            group = (item(1,2),)
            self.assertEqual(obs.issue(1,group,group,complete=True), bytes([2]))
            self.assertFalse(obs.finish((Link(token(1),bad),)))
            self.assertFalse(obs.valid or obs.recent or obs.obs.tables)

    def test_invalid_prior_answer_cannot_commit(self):
        obs = opened(self.kind)
        group = (item(1,2),)
        obs.issue(1, group, group, complete=True)
        self.assertNotEqual(obs.pending[2], bytes([1]))
        obs.pending = (*obs.pending[:2], bytes([1]), *obs.pending[3:])
        self.assertFalse(obs.finish((Link(token(1),token(0)),)))
        self.assertFalse(obs.valid or obs.recent or obs.obs.tables)


@unittest.skipUnless(find_spec('_phase_frontier') is not None, 'optional CPython extension')
class NativeIssue(Issue):
    kind = early.NativeStream


class DeferredClosure(unittest.TestCase):
    def test_reconstruct_validated_hint_before_closure_without_dll(self):
        # Exercise only the Python wrapper. Stub replies are not a native
        # implementation test, and no extension module is loaded here.
        for reply, accepted in ((None,True), (bytes([2]),True), (bytes([1]),False)):
            native = Mock()
            native.issue.side_effect = [None,reply]
            with patch.dict(sys.modules, {'_phase_frontier':native}):
                obs = stream(early.NativeStream)
            visible = (item(0),)
            obs.issue(0, visible, visible, complete=True)
            self.assertTrue(obs.finish((Link(token(0), token(0)),)))
            x = item(1,2)
            payload = obs.issue(1,(masked(x),),(x,),complete=True)
            self.assertEqual(payload, reply if reply is not None else bytes([2]))
            self.assertEqual(obs.finish((Link(token(1),token(8)),)), accepted)
            self.assertEqual(obs.valid, accepted)
            if accepted:
                self.assertEqual(obs.recent[token(8)], {(1,3)})
                self.assertEqual(obs.obs.model.objects[token(8)], {(1,3)})
            else:
                self.assertFalse(obs.obs.tables or obs.recent)


def table_for_span_test():
    # An interval can make a coarse lookup ambiguous while a more precise
    # lookup still yields a singleton. The exact aged set may be nontrivial.
    first = Rule(2, 7, ((5,8), (17,19)))
    other = Rule(2, 7, ((9,11),))
    neutral = Rule(1, 1, ())
    union = agree((first,other))
    flags = (union,agree((other,)),agree((first,)))
    second = (neutral,neutral,UNKNOWN)
    known = ((flags,(neutral,)*3), {3:(first,neutral), None:(other,neutral)})
    unknown = (((agree((other,)),agree((other,)),UNKNOWN), second),
               {None:(other,neutral)})
    return Frontier(2, UNKNOWN, (union,neutral), {None:unknown, 1:known})


class Lookup(unittest.TestCase):
    def test_inclusive_ranges_against_exact_projection(self):
        table = table_for_span_test()
        for tick in range(3,22):
            for host, obj in ((1,3),(1,8),(2,9)):
                for method in ('GET','POST'):
                    x = item(1,host,obj,verb=method)
                    hint = Hint(token(1),token(0),method,host,host == 1 and obj == 3)
                    self.assertEqual(early.lookup(table,tick,x),
                                     decide(table,tick,method,host,obj))
                    self.assertEqual(early.lookup(table,tick,hint),
                                     decide(table,tick,method,host,repeated=hint.repeated))

    def test_reject_stale_or_noninteger_tick(self):
        table = table_for_span_test()
        self.assertEqual(early.lookup(table,(1<<64)-1,item(1)), 2)
        for tick in (-1, 0, 1, 2, True, 4.0, None, '4', 1<<64):
            for field in (item(1), Hint(token(1),token(0),'GET',1,True)):
                self.assertEqual(early.lookup(table,tick,field), ALL)

    def test_invalid_repeat_type(self):
        table = table_for_span_test()
        for bad in (0, 1, None, 'yes', ()):
            hint = Hint(token(1),token(0),'GET',1,bad)
            self.assertEqual(early.lookup(table,3,hint), ALL)

    def test_method_consensus_cannot_override_an_empty_bit(self):
        # A true repeat on an unseen host is impossible. The method-only
        # shortcut must not turn an empty set into a confident answer.
        table = table_for_span_test()
        for tick in (3,5,9,15):
            hint = Hint(token(1), token(0), 'GET', 999, True)
            self.assertEqual(early.lookup(table,tick,hint),
                             decide(table,tick,'GET',999,repeated=True))


if __name__ == '__main__':
    unittest.main()
