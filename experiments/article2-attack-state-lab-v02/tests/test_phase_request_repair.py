"""Two-stage evidence on invented, task-local histories. No archive is used."""
import unittest
from itertools import product

from phase_request_history import ALL
from phase_request_object_choice import Answer
from phase_request_repair import Hint, Report, Stream, Update, infer
from phase_request_series import Link
from test_phase_request_omission_ready import trained
from test_phase_request_recurrence import item


SCOPE = ('session', 'task', 1)
HIDDEN = Hint('r', 'a', 'GET', 2)
LINKS = (Link('r', 'b'),)
REPORT = Report(SCOPE, 10, HIDDEN, 8, 24)
GAP = Update(None, 'gap')


def warm(previous=((1, 6), (2, 6)), *, uncertainty=0):
    # Keep both stages within the age bound of the artificial model.
    stream = Stream(SCOPE, *trained(True)[:3], (100,)*5, uncertainty=uncertainty)
    for i, (service, obj) in enumerate(previous):
        stream.begin(3*i, (item(i, service, obj),), complete=True)
        stream.issue(3*i+1, {})
        if stream.close((Link(str(i), 'a'),), 3*i+2, {}, {}) != {}:
            raise AssertionError('failed visible warm-up')
    choice, = stream.begin(10, (HIDDEN,), complete=True)
    return stream, choice


class Membership(unittest.TestCase):
    def test_intersection_with_negative_constraints_and_unseen_objects(self):
        # Two outsiders represent the unbounded complement of the named classes.
        subsets = [frozenset(j for j in range(3) if bits & 1 << j) for bits in range(8)]
        all_facts = list(product(subsets, (False, True)))
        for facts in product(all_facts, repeat=2):
            candidates = {x for x in range(5) if all((x in s) == b for s, b in facts)}
            for proposed in (None, 0, 1, 2, 3):
                if proposed in candidates:
                    expected = Update(proposed, 'consistent')
                elif len(candidates) == 1:
                    expected = Update(next(iter(candidates)), 'unique')
                else:
                    expected = GAP
                self.assertEqual(infer(proposed, facts), expected)
                self.assertEqual(infer(proposed, facts[::-1]), expected)
        self.assertEqual(infer(None, ()), GAP)
        self.assertEqual(infer(0, ()), Update(0, 'consistent'))

    def test_rejects_bad_fields(self):
        for obj in (True, -1, 1.0):
            with self.assertRaises(ValueError):
                infer(obj, ())
        for fact in (({0}, True), (frozenset({False}), True), (frozenset({0}), 1)):
            with self.assertRaises(ValueError):
                infer(None, (fact,))


class TwoStages(unittest.TestCase):
    def test_repair_changes_only_subsequent_history(self):
        observed = []
        for late in (True, False):
            stream, choice = warm()
            with self.assertRaises(ValueError):
                stream.questions()
            frozen = stream.issue(20, {})
            question = stream.questions()['r']
            self.assertEqual(question.members, {6})
            updates = stream.close(LINKS, 30, {'r': REPORT}, {'r': Answer(question, late, 25)})
            # If 6 was used but the late source also says otherwise, the
            # wrong report 8 is consistent. The method cannot detect this.
            expected = Update(6, 'unique') if late else Update(8, 'consistent')
            self.assertEqual(updates, {'r': expected})
            self.assertEqual(frozen, (choice.fallback,))
            self.assertEqual(frozen, (6,))
            next_choice, = stream.begin(31, (Hint('n', 'b', 'GET', 2),), complete=True)
            observed.append(next_choice.question.members)
        self.assertEqual(observed, [{6}, {6, 8}])

    def test_contradiction_after_issue_preserves_original_mask(self):
        stream, choice = warm()
        issued = stream.issue(20, {'r': Answer(choice.question, True, 15)})
        q = stream.questions()['r']
        self.assertEqual(stream.close(LINKS, 30, {'r': REPORT}, {'r': Answer(q, False, 26)}),
                         {'r': GAP})
        self.assertEqual(issued, (4,))
        self.assertTrue(stream.valid)
        stream.begin(31, (Hint('n', 'b', 'GET', 2),), complete=True)
        stream.issue(40, {})
        self.assertNotIn(8, stream.questions()['n'].members)

    def test_no_early_question_and_nonunique_receiver(self):
        for members, expected in ((((2, 6),), Update(6, 'unique')),
                                  (((2, 6), (2, 7)), GAP)):
            stream, choice = warm(members)
            self.assertIsNone(choice.question)
            self.assertEqual(stream.issue(20, {}), (ALL,))
            repeated = Answer(stream.questions()['r'], True, 25)
            self.assertEqual(stream.close(LINKS, 30, {}, {'r': repeated}), {'r': expected})
            self.assertTrue(stream.valid)

    def test_no_service_receipt_and_no_receiver_keep_gap_local(self):
        stream, _ = warm()
        stream.issue(20, {})
        self.assertEqual(stream.close(LINKS, 30, {}, {}), {'r': GAP})
        self.assertTrue(stream.valid)
        stream.begin(31, (item('n', 2, 8, key='b'),), complete=True)
        stream.issue(40, {})
        self.assertEqual(stream.close((Link('n', 'b'),), 50, {}, {}), {})

    def test_equal_candidates_on_parallel_requests_do_not_share_answers(self):
        stream = Stream(SCOPE, *trained(True))
        stream.begin(0, (item('x', 2, 6), item('y', 2, 6, key='b')), complete=True)
        stream.issue(1, {})
        self.assertEqual(stream.close((Link('x', 'a'), Link('y', 'b')), 2, {}, {}), {})
        stream.begin(10, (HIDDEN, Hint('s', 'b', 'GET', 2)), complete=True)
        self.assertEqual(stream.issue(20, {}), (ALL, ALL))
        questions = stream.questions()
        self.assertEqual(questions['r'].members, questions['s'].members)
        reply = Answer(questions['r'], True, 25)
        updates = stream.close((Link('s', 'b'), Link('r', 'a')), 30, {},
                               {'s': reply, 'r': reply})
        self.assertEqual(updates, {'r': Update(6, 'unique'), 's': GAP})

    def test_margin_is_strict_for_each_source(self):
        for t in (12, 13, 17, 18):
            stream, choice = warm(uncertainty=1)
            accepted = 12 < t < 18
            early = Answer(choice.question, True, t)
            self.assertEqual(stream.issue(20, {'r': early}), (4 if accepted else 6,))
            self.assertEqual(stream.close(LINKS, 30, {}, {}),
                             {'r': Update(6, 'unique') if accepted else GAP})
            for service in (False, True):
                stream, _ = warm(uncertainty=1)
                stream.issue(20, {})
                report = REPORT._replace(received=t+10)
                reply = Answer(stream.questions()['r'], True, t+10)
                results = stream.close(LINKS, 30, {'r': report} if service else {},
                                       {} if service else {'r': reply})
                expected = Update(8, 'consistent') if service else Update(6, 'unique')
                self.assertEqual(results, {'r': expected if accepted else GAP})

    def test_replayed_early_response_cannot_fill_late_role(self):
        stream, choice = warm()
        early = Answer(choice.question, True, 15)
        stream.issue(20, {})
        stream.questions()
        self.assertEqual(stream.close(LINKS, 30, {}, {'r': early}), {'r': GAP})
        stream.begin(31, (Hint('n', 'b', 'GET', 2),), complete=True)
        stream.issue(40, {})
        stream.questions()
        old = early._replace(received=45)
        self.assertEqual(stream.close((Link('n', 'b'),), 50, {}, {'n': old}), {'n': GAP})

    def test_receipt_retimed_for_wrong_role_is_ignored(self):
        stream, choice = warm()
        stream.issue(20, {})
        repeat = stream.questions()['r']
        self.assertEqual(tuple(choice.question), tuple(repeat))
        retimed = Answer(choice.question, True, 25)
        self.assertEqual(stream.close(LINKS, 30, {}, {'r': retimed}), {'r': GAP})
        stream, choice = warm()
        wrong = Answer(repeat, True, 15)
        self.assertEqual(stream.issue(20, {'r': wrong}), (choice.fallback,))
        self.assertEqual(stream.close(LINKS, 30, {}, {}), {'r': GAP})

    def test_foreign_answers_are_ignored_and_foreign_receipts_retire(self):
        for changes in (dict(scope=('session', 'task', 2)), dict(tick=9),
                        dict(hint=HIDDEN._replace(request='another')),
                        dict(hint=HIDDEN._replace(before='other')),
                        dict(hint=HIDDEN._replace(method='POST')),
                        dict(hint=HIDDEN._replace(service=3))):
            stream, choice = warm()
            early = Answer(choice.question._replace(**changes), True, 15)
            self.assertEqual(stream.issue(20, {'r': early}), (choice.fallback,))
            late = Answer(stream.questions()['r']._replace(**changes), True, 25)
            self.assertEqual(stream.close(LINKS, 30, {}, {'r': late}), {'r': GAP})
            stream, _ = warm()
            stream.issue(20, {})
            self.assertIsNone(stream.close(LINKS, 30, {'r': REPORT._replace(**changes)}, {}))
            self.assertFalse(stream.valid)

    def test_invalid_order_or_linkage_retires_version(self):
        stream, _ = warm()
        self.assertIsNone(stream.close(LINKS, 30, {}, {}))
        self.assertFalse(stream.valid)
        for links, reports in (((), {}), ((Link('other', 'b'),), {}), (LINKS, {'x': REPORT})):
            stream, _ = warm()
            stream.issue(20, {})
            self.assertIsNone(stream.close(links, 30, reports, {}))
            self.assertFalse(stream.valid)
        stream, _ = warm()
        stream.issue(20, {})
        self.assertEqual(stream.issue(21, {}), (ALL,))
        self.assertFalse(stream.valid)
        stream, _ = warm()
        stream.issue(20, {})
        stream.close(LINKS, 30, {}, {})
        stream.begin(30, (item('n', key='b'),), complete=True)
        self.assertFalse(stream.valid)
