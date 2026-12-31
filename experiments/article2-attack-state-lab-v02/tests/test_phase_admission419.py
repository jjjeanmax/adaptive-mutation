from itertools import permutations, product
import unittest

from phase_admission419 import ALL, CASE, EMPTY, ROUTINE, Observation, Receiver, Ticket, project
from phase_outputs418 import Outputs


class TestAdmission(unittest.TestCase):
    def setUp(self):
        self.admission = object()
        self.live = Ticket(object(), object(), 11, 4)
        self.model = Outputs(((4, 1, 2), (2, 1, 4)), ((7, 7, 7),) * 2)
        self.revision = 23
        self.record = project(self.live, self.model, self.revision)
        self.r = Receiver()

    def begin(self, targets=None, context=None):
        self.admission = object()
        return self.r.begin(self.admission, self.live, self.revision, self.record,
                            targets, context)

    def resolve(self, branch):
        return self.r.resolve(self.admission, self.live, self.revision, branch)

    def assert_passive(self, answer):
        self.assertEqual(answer.phases, 0b111111)
        self.assertIs(answer.authorized, False)

    def test_hidden_branch_preserves_pairs_until_binding(self):
        self.assertEqual(self.resolve(1), EMPTY)
        for flag, composition, scope in ((0, ((4, 3),), 1), (1, ((2, 5),), 2)):
            early = self.begin()
            self.assertEqual(early.composition, ((2, 5), (4, 3)))
            self.assertEqual(early.scope, 3)
            self.assertEqual(self.resolve(None), early)
            late = self.resolve(flag)
            self.assertEqual((late.composition, late.scope), (composition, scope))
            for answer in (early, late):
                self.assertEqual((answer.conditional, answer.unlinked), (63, 63))
                self.assert_passive(answer)

    def test_same_recipient_gets_union_regardless_of_column_order(self):
        for left, right, restricted in product(range(8), range(8), (1, 2, 4)):
            ticket = self.live._replace(restricted=restricted)
            model = self.model._replace(exact=((4, left, right), (4, right, left)))
            a = self.r.begin(object(), ticket, 0, project(ticket, model, 0))
            fields = left | right
            self.assertEqual(a.composition, ((4, fields),))
            self.assertEqual(a.scope, 2 if fields & restricted else 1)
            self.assert_passive(a)

    def test_exercise_labels_do_not_become_real_phase_evidence(self):
        for targets, context, flag in product(((3, 5), (5, 3)),
                                              (None, ROUTINE, CASE, True, 8, 63),
                                              (None, 0, 1)):
            a = self.begin(targets, context)
            if flag is not None:
                a = self.resolve(flag)
            masks = (3, 5) if flag is None else ((3, 5)[flag],)
            mechanisms = sum((8, 32)[targets.index(m)] for m in masks)
            expected = mechanisms | 1
            if type(context) is int:
                expected = {ROUTINE: 1, CASE: mechanisms}.get(context, expected)
            self.assertEqual(a.conditional, expected)
            self.assertEqual(a.unlinked, mechanisms | 1)
            self.assert_passive(a)

    def test_no_catalogue_or_unmapped_branch_keeps_all_phases(self):
        for targets in (None, (), (3,), [3, 5], (3, 3), (3, 7), (3.0, 5), (3, 6)):
            for context in (ROUTINE, CASE):
                a = self.begin(targets, context)
                self.assertEqual((a.conditional, a.unlinked), (ALL, ALL))
                self.assertIsNotNone(a.composition)
                self.assert_passive(a)
        self.assertEqual(self.resolve(1).conditional, ALL)

    def test_all_permutations_of_exercise_targets(self):
        for link, obj, missing in permutations((3, 5, 6)):
            for fields, expected in ((link, 8), (obj, 32), (missing, ALL)):
                model = self.model._replace(exact=((1, fields, 0),) * 2)
                a = self.r.begin(object(), self.live, 0, project(self.live, model, 0),
                                 (link, obj), CASE)
                self.assertEqual((a.conditional, a.unlinked), (expected, expected | 1))
                self.assert_passive(a)

    def test_registration_rejects_missing_or_malformed_identifiers(self):
        for key, value in (('executor', None), ('statement', None),
                           ('generation', -1), ('generation', True),
                           ('restricted', True), ('restricted', 3), ('restricted', 0)):
            invalid = self.live._replace(**{key: value})
            self.assertIsNone(project(invalid, self.model, 1))
            with self.assertRaises(ValueError):
                Observation(invalid, self.model, 1)
        for revision in (-1, True, 1.0, None):
            self.assertIsNone(project(self.live, self.model, revision))
        self.assertIsNone(project(tuple(self.live), self.model, 1))

    def test_missing_program_or_lost_registration_erases_previous_prediction(self):
        malformed = self.model._replace(exact=((4, 1, 2), (4, 8, 2)))
        for record in (None, project(self.live, None, 23), project(self.live, malformed, 23)):
            self.assertNotEqual(self.begin(), EMPTY)
            previous = self.admission
            new = object()
            a = self.r.begin(new, self.live, 23, record, (3, 5), CASE)
            self.assertEqual(a, EMPTY)
            self.assert_passive(a)
            self.assertEqual(self.r.resolve(previous, self.live, 23, 0), EMPTY)
            self.assertEqual(self.r.resolve(new, self.live, 23, 1), EMPTY)

    def test_foreign_registration_even_on_same_statement_and_generation(self):
        for other in (self.live._replace(), self.live._replace(executor=object()),
                      self.live._replace(statement=object()), self.live._replace(generation=12),
                      self.live._replace(restricted=1)):
            foreign = project(other, self.model, 23)
            self.assertEqual(self.r.begin(object(), self.live, 23, foreign), EMPTY)
        self.assertEqual(self.r.begin(None, self.live, 23, self.record), EMPTY)
        self.assertEqual(self.r.begin(object(), self.live, 24, self.record), EMPTY)

    def test_late_answer_uses_single_pass(self):
        for flag in (None, 0, 1, 2, True):
            self.begin((3, 5), CASE)
            expected = self.resolve(flag)
            late = self.r.begin(object(), self.live, 23, self.record, (3, 5), CASE, branch=flag)
            self.assertEqual(expected, late)

    def test_registration_fields_cannot_be_substituted(self):
        other = self.live._replace(restricted=1)
        alternate = project(other, self.model, 24)
        for key in ('projection', 'ticket', 'expected_revision'):
            with self.assertRaises(AttributeError):
                setattr(self.record, key, getattr(alternate, key))
            with self.assertRaises(AttributeError):
                delattr(self.record, key)
        self.assertEqual(self.begin().scope, 3)
        self.assertEqual(self.resolve(0).scope, 1)

    def test_stale_admission_or_identity_invalidates_pending_registration(self):
        for key in ('admission', 'ticket', 'revision'):
            current = ['same value']
            self.r.begin(current, self.live, 23, self.record)
            a = self.r.resolve(list(current) if key == 'admission' else current,
                               self.live._replace() if key == 'ticket' else self.live,
                               24 if key == 'revision' else 23, 1)
            self.assertEqual(a, EMPTY)
            self.assertEqual(self.r.resolve(current, self.live, 23, 1), EMPTY)
        self.begin()
        self.r.close()
        self.assertEqual(self.resolve(0), EMPTY)

    def test_next_job_never_inherits_a_bound_flag_or_exercise_context(self):
        self.begin((3, 5), CASE)
        self.assertEqual(self.resolve(0).conditional, 8)
        self.r.close()
        second = self.begin()
        self.assertEqual(second.composition, ((2, 5), (4, 3)))
        self.assertEqual((second.conditional, second.unlinked), (ALL, ALL))
        confirmed = self.resolve(1)
        self.assertEqual(confirmed.composition, ((2, 5),))
        self.assertEqual((confirmed.conditional, confirmed.unlinked), (ALL, ALL))
        self.assert_passive(confirmed)

    def test_malformed_binding_or_change_after_binding_is_terminal(self):
        for flag in (True, False, 2, -1, 1.0, '0'):
            self.begin()
            self.assertEqual(self.resolve(flag), EMPTY)
            self.assertEqual(self.resolve(0), EMPTY)
        for first in (0, 1):
            for next_flag in (None, 1 - first, bool(first)):
                self.begin()
                confirmed = self.resolve(first)
                self.assertNotEqual(confirmed, EMPTY)
                self.assertEqual(self.resolve(first), confirmed)
                self.assertEqual(self.resolve(next_flag), EMPTY)
                self.assertEqual(self.resolve(first), EMPTY)
