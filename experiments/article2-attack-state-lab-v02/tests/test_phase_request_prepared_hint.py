"""Cross-check early hidden-object decisions against the full passive observer."""
import unittest
from random import Random
from unittest.mock import patch

from phase_request_prepared_hint import HintStream
from phase_request_repair import Answer, Hint
from phase_request_streaming import Completed, Estimate, LIMIT, Link, PhaseStream
from test_phase_request_prepared_stream import create
from test_phase_request_recurrence import item
import test_phase_request_streaming as base


def stage(impl, repeated=None):
    s = create(impl)
    for i, host in enumerate((1, 2)):
        s.begin(3*i, 3*i, (item(i, host, 6),), complete=True)
        s.issue(3*i+1, {}, trusted=False)
        if not s.close((Link(str(i), 'a'),), 3*i+2, {}, verified=True):
            raise AssertionError('history rejected')
    choice, = s.begin(10, 10, (Hint('r', 'a', 'GET', 2, repeated),), complete=True)
    return s, choice


class SameContract(base.StreamingTests):
    def setUp(self):
        mock = patch.object(base, 'create', lambda: create(HintStream))
        self.addCleanup(mock.stop)
        mock.start()


class PreparedHintTests(unittest.TestCase):
    def test_strict_scope_reply_and_closed_state(self):
        onward = []
        for case in ('yes', 'no', 'lost', 'other', 'before', 'tied', 'foreign',
                     'untrusted', 'partial', 'integer'):
            ref, c = stage(PhaseStream)
            s, alt = stage(HintStream, True)
            self.assertEqual(c, alt)
            self.assertNotEqual(c.yes, c.no)
            q = c.question
            self.assertEqual(q.hint.before, 'line1')
            self.assertIsNone(q.hint.repeated)
            if case == 'foreign':
                q = q._replace(scope=('s','task',2))
            if case == 'partial':
                q = q._replace(members=frozenset())
            bit = 1 if case == 'integer' else case != 'no'
            reply = Answer(q, bit, {'before': 10, 'tied': 20}.get(case, 14))
            replies = {} if case == 'lost' else {'r': reply}
            if case == 'other':
                replies['other'] = reply
            trust = case != 'untrusted'
            result = s.issue(20, replies, trusted=trust)
            self.assertEqual(result, ref.issue(20, replies, trusted=trust))
            self.assertEqual(result[0].original,
                             {'yes': c.yes, 'no': c.no}.get(case, c.fallback))
            self.assertEqual(s.prepared_hints, 1)
            replies.clear()
            for owner in (s, ref):
                self.assertTrue(owner.close((Link('r', 'b'),), 23, {}, verified=True))
            self.assertEqual(s.counts, ref.counts)
            fields = (Hint('next', 'b', 'GET', 1),)
            self.assertEqual(s.begin(30, 30, fields, complete=True),
                             ref.begin(30, 30, fields, complete=True))
            out = s.issue(31, {}, trusted=False)
            self.assertEqual(out, ref.issue(31, {}, trusted=False))
            onward.append(out)
        self.assertEqual(len(set(onward)), 1)

    def test_cutoff_duplicate_and_reopen(self):
        for fault in ('clock', 'duplicate', 'again', 'no_issue', 'incomplete'):
            s, _ = stage(HintStream)
            if fault == 'again':
                s.begin(11, 11, (Hint('x', 'a', 'GET', 1),), complete=True)
            if fault == 'duplicate':
                s.issue(20, {}, trusted=True)
            if fault == 'no_issue':
                self.assertFalse(s.close((Link('r', 'b'),), 25, {}, verified=True))
            elif fault == 'incomplete':
                s.issue(20, {}, trusted=True)
                self.assertFalse(s.close((), 25, {}, verified=True))
            else:
                at = 10 if fault == 'clock' else 21
                self.assertEqual(s.issue(at, {}, trusted=True), (Estimate(),))
            self.assertFalse(s.valid)
            self.assertFalse(s._registered)

    def test_reversed_receipt_is_never_restored(self):
        for arrived in (99, 100, 101, 200):
            for hidden in (True, False):
                s = create(HintStream)
                _, (rec,) = base.run(s, 10, 'a', target=('b',))
                self.assertEqual(s.receipt(rec._replace(arrived=arrived), verified=True),
                                 arrived >= 100)
                if arrived < 100:
                    self.assertFalse(s.receipt(rec, verified=True))
                field = Hint('x', 'b', 'GET', 1) if hidden else item('x', key='b')
                s.begin(20, 200, (field,), complete=True)
                self.assertFalse(s.receipt(rec, verified=True))
                self.assertEqual(s.counts['retained'], int(100 <= arrived < 200))
                s.issue(21, {}, trusted=False)
                self.assertTrue(s.close((Link('x', 'b'),), 22, {}, verified=True))
                self.assertEqual(s._registered, {'x': 200})

    def test_equivalence_on_missing_parallel_rotated_and_aged_observations(self):
        ref, fast = create(PhaseStream), create(HintStream)
        rng = Random(219)
        at = 0
        names = ['a', 'b']
        for i in range(250):
            at += rng.choice([12]*7 + [LIMIT, LIMIT+1])
            fields, links, events, codes = [], [], [], {}
            for pos in range(2 if i%7 == 0 else 1):
                k = (pos+i)%2
                rid, before = f'{i}.{pos}', names[k]
                after = 'line.'+rid if rng.randrange(9) == 0 else before
                names[k] = after
                method, service = rng.choice(('GET','POST')), rng.randrange(3)
                f = (Hint(rid, before, method, service, rng.choice((None, True, False)))
                     if i%4 else item(rid, service, rng.randrange(3), method, before))
                fields.append(f)
                links.append(Link(rid, after))
                if i%9:
                    codes[rid] = rng.choice((200, 401, 404))
                    events.append(Completed(base.SCOPE, rid, before, after, codes[rid], at+1))
            choices = ref.begin(at, at, tuple(fields), complete=True)
            self.assertEqual(fast.begin(at, at, tuple(fields), complete=True), choices)
            self.assertEqual(ref.counts, fast.counts)
            replies = {c.question.hint.request: Answer(c.question, bool(i%2), at+1)
                       for c in choices if c.question}
            self.assertEqual(ref.issue(at+2, replies, trusted=True),
                             fast.issue(at+2, replies, trusted=True))
            for s in (ref, fast):
                self.assertTrue(s.close(tuple(links), at+3, codes, verified=True))
                for event in events:
                    self.assertTrue(s.receipt(event, verified=True))
                    if i%13 == 0:
                        self.assertFalse(s.receipt(event, verified=True))
            self.assertEqual(ref.counts, fast.counts)
        self.assertGreater(fast.prepared_hints, 60)
        self.assertLess(fast.prepared_hints, 180)
