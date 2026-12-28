import unittest

from phase_order_contract import compare, first_signal, UNKNOWN
from phase_request_arrival import Call
from phase_request_handler_history import CATALOG
from phase_request_routine_chain import Chain
from phase_request_read_continuity import candidate, DISPUTED
from phase_request_two_lines import GAP, DEPTH


class AssignmentTests(unittest.TestCase):
    plan = (('share_file', {'file_id': 1, 'user': 'a'}),
            ('share_file', {'file_id': 2, 'user': 'b'}),
            ('read_item', {'id': 'doc'}))

    def test_cannot_mix_assignment_rows(self):
        self.assertEqual(compare(self.plan, 'share_file', {'file_id': 1, 'user': 'b'}),
                         (1, 0, 1, 1, 1))
        self.assertEqual(compare(self.plan, 'share_file', {'file_id': True, 'user': 'a'}),
                         (1, 0, 1, 1, 1))
        self.assertEqual(compare(self.plan, 'share_file', {'user': 'a', 'file_id': 1}),
                         (1, 0, 0, 0, 0))

    def test_method_target_and_arguments(self):
        self.assertEqual(compare(self.plan, 'delete_file', {}), (1, 1, 1, 1, 1))
        self.assertEqual(compare(self.plan, 'read_item', {'id': 'other'}), (0, 0, 0, 0, 1))
        self.assertEqual(compare(self.plan, 'share_file', dict(user='a', file_id=1, title='x')),
                         (1, 0, 0, 1, 0))

    def test_unknown_not_quiet(self):
        self.assertEqual(compare(None, 'share_file', {}), (1, 2, 2, 2, 2))
        for name, args in [('unknown', {}), ('read_item', None), (None, {})]:
            self.assertEqual(compare(self.plan, name, args), (UNKNOWN,) * 5)
        self.assertEqual(first_signal([], False), (0, -1, -1, -1, -1))
        self.assertEqual(first_signal([(2, 1, 0, 2, 0), (1, 1, 2, 2, 0)], True),
                         (2, 1, -1, -1, 0))


class ContinuityTests(unittest.TestCase):
    call = Call('token', 'a', 'GET', 0, CATALOG)
    state = Chain(1, 10, 'a', 0, True, 1)

    def test_fixed_age_and_sliding_age(self):
        for at, expected in ((10, (25,25,25,8,0)), (GAP+1, (25,8,8,8,3)),
                             (GAP+10, (25,25,8,8,1)), (GAP+11, (25,25,25,8,0))):
            self.assertEqual(candidate(DISPUTED, self.state, at, self.call), expected)

    def test_no_inference_on_other_sets_or_missing_support(self):
        for mask in range(1,64):
            if mask != DISPUTED:
                self.assertEqual(candidate(mask, self.state, 20, self.call), (mask,)*4+(0,))
        for c in (None, self.state._replace(scoped=False), self.state._replace(reads=0),
                  self.state._replace(reads=DEPTH-1), self.state._replace(key='b'),
                  self.state._replace(service=1)):
            self.assertEqual(candidate(DISPUTED, c, 20, self.call), (25,25,25,8,0))

    def test_same_retry_cannot_prove_intent(self):
        for truth in (1,8,16):
            answer = candidate(DISPUTED, self.state, 20, self.call)
            self.assertTrue(answer.baseline & truth)
            self.assertEqual(bool(answer.sliding & truth), truth == 8)
