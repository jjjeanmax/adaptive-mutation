from itertools import permutations, product
import unittest

from phase_admission419 import CASE, EMPTY, ROUTINE, Receiver, Ticket, project
from phase_outputs418 import Outputs
from phase_reuse419b import Reuse, install


class TestReuse(unittest.TestCase):
    def setUp(self):
        self.statement = ['equal contents']
        self.model = Outputs(((4, 1, 2), (2, 1, 4)), ((7, 7, 7),) * 2)
        self.targets = (3, 5)
        self.live = Ticket(object(), self.statement, 8, 4)
        self.plan = install(self.statement, self.model, 1, self.targets)
        self.reader = Reuse()

    def begin(self, **replace):
        args = dict(token=object(), live=self.live, revision=1, observed=self.plan,
                    targets=self.targets, context=CASE)
        args.update(replace)
        self.token = args['token']
        return self.reader.begin(**args)

    def resolve(self, flag):
        return self.reader.resolve(self.token, self.live, 1, flag)

    def test_all_fields_contexts_flags_and_schemas_match_fresh_419(self):
        fresh = Receiver()
        for a, b, c in permutations((1, 2, 4)):
            targets = (a | b, a | c)
            for other in (b, c):
                model = self.model._replace(exact=((c, b, a), (c, a, other)))
                plan = install(self.statement, model, 1, targets)
                self.assertIsNotNone(plan)
                for field, role, flag in product((1, 2, 4), (None, ROUTINE, CASE), (0, 1, None)):
                    live = Ticket(object(), self.statement, 40, field)
                    token = object()
                    first = self.reader.begin(token, live, 1, plan, tuple(list(targets)), role)
                    control = fresh.begin(token, live, 1, project(live, model, 1), targets, role)
                    self.assertNotEqual(first, EMPTY)
                    self.assertEqual(first, control)
                    final = self.reader.resolve(token, live, 1, flag)
                    self.assertEqual(final, fresh.resolve(token, live, 1, flag))
                    for answer in (first, final):
                        self.assertEqual(answer.phases, 63)
                        self.assertIs(answer.authorized, False)
                        self.assertEqual(answer.unlinked & 1, 1)
                        if role is None:
                            self.assertEqual(answer.conditional, answer.unlinked)
                            self.assertNotEqual(answer.conditional, ROUTINE)
                    self.reader.close()
                    fresh.close()

    def test_reassignment_changes_scope_and_role_but_not_dependencies(self):
        first = self.begin(context=ROUTINE)
        self.assertEqual((first.scope, first.conditional), (3, 1))
        old = self.resolve(0)
        self.assertEqual((old.scope, old.composition), (1, ((4, 3),)))
        self.reader.close()
        other = Ticket(object(), self.statement, 9, 1)
        second = self.begin(live=other, context=None)
        self.assertEqual((second.scope, second.conditional), (2, 41))
        new = self.reader.resolve(self.token, other, 1, 0)
        self.assertEqual((new.scope, new.conditional, new.composition), (2, 9, old.composition))

    def test_no_new_answers_allocated_for_equivalent_jobs(self):
        a = self.begin()
        b = self.resolve(1)
        self.reader.close()
        self.assertIs(self.begin(), a)
        self.assertIs(self.resolve(1), b)
        self.assertEqual(b.conditional, 32)

    def test_bad_program_or_shape_is_not_installable(self):
        for model in (None, object(), self.model._replace(exact=()),
                      self.model._replace(exact=((1, 2, 1), (2, 1, 8))),
                      self.model._replace(exact=((True, 1, 2), (2, 1, 4))),
                      self.model._replace(exact=((4, 1, 2), (2, 2, 4)))):
            self.assertIsNone(install(self.statement, model, 1, self.targets))
        self.assertIsNone(install(None, self.model, 1, self.targets))
        for rev in (None, -1, 1.0, False, True):
            self.assertIsNone(install(self.statement, self.model, rev, self.targets))

    def test_malformed_schema_on_install_or_admission(self):
        for targets in (None, (), (3,), (3, 5, 6), [3, 5], (3, 3), (3, 7), (3, True),
                        (False, 5), (3.0, 5), (3, 5.0)):
            self.assertIsNone(install(self.statement, self.model, 1, targets))
            self.assertEqual(self.begin(targets=targets), EMPTY)
        self.assertEqual(self.begin(targets=(5, 3)), EMPTY)
        self.assertEqual(self.begin(targets=(3, 6)), EMPTY)

    def test_program_and_schema_are_immutable(self):
        for name in ('statement', 'revision', 'targets', 'answers'):
            with self.assertRaises(AttributeError):
                setattr(self.plan, name, None)
            with self.assertRaises(AttributeError):
                delattr(self.plan, name)
        with self.assertRaises(TypeError):
            self.plan.answers[0][0][0] = EMPTY
        with self.assertRaises(ValueError):
            self.plan.__init__(object(), self.model, 1, self.targets)

    def test_admission_rejects_replaced_statement_old_revision_and_missing_plan(self):
        for args in (dict(token=None), dict(revision=True), dict(revision=2),
                     dict(observed=install(list(self.statement), self.model, 1, self.targets)),
                     dict(observed=install(self.statement, self.model, 2, self.targets)),
                     dict(observed=project(self.live, self.model, 1)), dict(observed=None)):
            self.assertNotEqual(self.begin(), EMPTY)
            prior = self.token
            self.assertEqual(self.begin(**args), EMPTY)
            self.assertEqual(self.reader.resolve(prior, self.live, 1, 0), EMPTY)

    def test_invalid_live_credential_or_context_is_not_an_unknown_role(self):
        for live in (None, tuple(self.live), self.live._replace(executor=None),
                     self.live._replace(generation=True), self.live._replace(generation=-1),
                     self.live._replace(restricted=True), self.live._replace(restricted=0),
                     self.live._replace(restricted=3), self.live._replace(restricted=2.0)):
            self.assertEqual(self.begin(live=live), EMPTY)
        for role in (True, False, 1.0, 0, 'case', 8, 63):
            self.assertEqual(self.begin(context=role), EMPTY)

    def test_only_same_token_and_live_ticket_can_refine(self):
        for key in ('token', 'live', 'revision', 'bool'):
            self.begin(token=['same data'])
            invalid = self.reader.resolve(list(self.token) if key == 'token' else self.token,
                                          self.live._replace() if key == 'live' else self.live,
                                          {'revision': 2, 'bool': True}.get(key, 1), 0)
            self.assertEqual(invalid, EMPTY)
            self.assertEqual(self.resolve(0), EMPTY)
        self.begin()
        self.reader.close()
        self.assertEqual(self.resolve(1), EMPTY)

    def test_duplicate_active_token_fails_closed(self):
        self.begin()
        self.resolve(1)
        self.assertEqual(self.begin(token=self.token), EMPTY)
        self.assertEqual(self.resolve(1), EMPTY)
        self.assertNotEqual(self.begin(), EMPTY)
        self.assertNotEqual(self.resolve(0), EMPTY)

    def test_flag_is_optional_until_bound_then_cannot_change(self):
        for flag in (None, 0, 1):
            for bad in (False, True, 0.0, -1, 2, '1') + (() if flag is None else (None, 1-flag)):
                self.begin()
                confirmed = self.resolve(flag)
                self.assertNotEqual(confirmed, EMPTY)
                self.assertIs(self.resolve(flag), confirmed)
                self.assertEqual(self.resolve(bad), EMPTY)
                self.assertEqual(self.resolve(flag), EMPTY)
