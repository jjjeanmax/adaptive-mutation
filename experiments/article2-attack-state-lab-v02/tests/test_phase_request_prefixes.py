"""Independent forward replay of all short two-lane histories before intake."""
from functools import lru_cache
from itertools import product
from time import perf_counter_ns
import unittest

from phase_request_checked import receive
from phase_request_history import ALL, HISTORY, Completion, Query
from phase_request_prefixes import Prefixes
from phase_request_ready import PreparedObserver
from phase_request_switch import Switches


def counts(q):
    return tuple(15 if i == q else 0 for i in range(6))


# Last two observed symbols distinguish non-empty histories. Switching service
# changes the public mask of GET even when the frequency table yields q3/q5.
TABLE = [{(0,): counts(5), (1,): counts(2)},
         {(0, (0, 0)): counts(3), (0, (2, 0)): counts(4),
          (0, (1, 0)): counts(1), (1, (0, 0)): counts(0)}] + [{} for _ in range(4)]
MODEL = (TABLE, 530000)
EXTRA = {(False, False, False): counts(4)}


@lru_cache(maxsize=256)
def forward(history, current):
    """Unmodified checked 143C, one fresh instance for a possible owner."""
    state = Switches(PreparedObserver(MODEL, EXTRA))
    for i, (method, obj, service, status) in enumerate(history + (current + (None,),)):
        q = Query(str(i), 'caller', obj, method)
        now = perf_counter_ns()
        mask = receive(state, state.version, i, q, q, now, True, state.owner,
                       q, now, True, service, service)
        if not state.valid or q.request not in state.pending:
            raise AssertionError('unusable reference replay')
        if i == len(history):
            return mask
        outcome = Completion(q, 'caller', 200 if status is None else status, status is not None)
        if not state.finish(i, ((outcome, None),), complete=True):
            raise AssertionError('invalid reference completion')


def oracle(prefix, current):
    """Enumerate assignments from scratch; no state or cache from Prefixes."""
    size = sum(event[0] != 'return' for event in prefix)
    union = owners = 0
    for values in product((0, 1), repeat=size):
        labels = iter(values)
        histories = ([], [])
        busy = {}
        for event in prefix:
            if event[0] == 'return':
                _, lane, code = event
                if lane not in busy or busy.pop(lane) not in (None, code):
                    break
            else:
                lane = next(labels)
                if lane in busy:
                    break
                busy[lane] = event[-1]
                histories[lane].append(event)
        else:
            for lane in (0, 1):
                if lane not in busy:
                    owners |= 1 << lane
                    union |= forward(tuple(histories[lane]), current)
    return union, owners


class AnonymousIntake(unittest.TestCase):
    def replay(self, events):
        state = Prefixes(MODEL, EXTRA)
        results = []
        for tick, event in enumerate(events):
            if event[0] == 'return':
                self.assertTrue(state.returned(tick, *event[1:]))
                continue
            # Only the previous events and the current request fields are known.
            current = event[:3]
            expected = oracle(events[:tick], current)
            choice = state.begin(tick, *current)
            self.assertEqual(choice.reason, 'available')
            self.assertEqual((choice.mask, choice.owners), expected)
            results.append(choice)
            self.assertTrue(state.finish(event[-1]))
        return results

    def test_all_short_assignments_and_alias_swap(self):
        masks = set()
        for statuses in product((200, 409, None), repeat=3):
            a, b, c = statuses
            results = []
            for x, y in ((0, 1), (1, 0)):
                events = [('GET', 1, 0, a), ('POST', 2, 1, b),
                          ('return', x, a or 404), ('GET', 3, 0, c),
                          ('return', y, b or 200), ('return', x, c or 409),
                          ('GET', 1, 0, 200), ('GET', 3, 1, 204),
                          ('return', y, 204), ('POST', 1, 1, 409),
                          ('return', x, 200), ('GET', 2, 0, 200)]
                answers = self.replay(events)
                masks.update(r.mask for r in answers)
                results.append(answers)
            for first, second in zip(*results, strict=True):
                self.assertEqual((first.mask, first.states), (second.mask, second.states))
                self.assertEqual({1: 2, 2: 1, 3: 3}[first.owners], second.owners)
        self.assertIn(ALL, masks)
        self.assertTrue(any(x.bit_count() == 1 for x in masks))
        self.assertTrue(any(1 < x.bit_count() < 6 for x in masks))

    def test_service_switch_read_window_and_post(self):
        # Keep caller 1 busy. All later requests must belong to caller 0.
        events = [('POST', 0, 0, 409), ('GET', 1, 0, 204), ('return', 0, 204)]
        for i in range(6):
            events.extend([('GET', 1, 1, 200), ('return', 0, 200)])
        events.append(('POST', 3, 1, None))
        results = self.replay(events)
        self.assertEqual([x.mask for x in results[2:]], [35, 11, 11, 11, 8, 8, 16])
        self.assertTrue(all(x.owners == 1 for x in results[2:]))

    def test_current_code_and_future_return_do_not_affect_earlier_choice(self):
        prefix = [('GET', 1, 0, 200), ('return', 0, 200),
                  ('POST', 2, 1, 404), ('return', 1, 404)]
        choices = []
        for hidden, lane, status in product((True, False), (0, 1), (200, 401)):
            records = prefix + [('GET', 3, 0, None if hidden else status),
                                ('return', lane, status), ('GET', 3, 0, 200)]
            choices.append(self.replay(records)[2])
        self.assertEqual(len(set(choices)), 1)
        self.assertEqual(choices[0].owners, 3)
        self.assertNotEqual(choices[0].mask, ALL)

    def test_hidden_outcomes_never_imputed_from_returns(self):
        for status in (200, 404):
            events = [('POST', 0, 1, 200), ('GET', 1, 0, 404), ('return', 0, 404)]
            for i in range(4):
                events.extend([('GET', 1, 0, None), ('return', 0, status)])
            events.append(('GET', 1, 0, 200))
            answers = self.replay(events)
            self.assertEqual(answers[-1].owners, 1)
            self.assertEqual(answers[-1].mask, ALL)

    def test_conflict_and_invalid_order_never_resume(self):
        for tick, action, reason in (
                (2, lambda p: p.returned(2, 0, 404), 'conflict'),
                (1, lambda p: p.returned(1, 0, 200), 'invalid'),
                (0, lambda p: p.returned(0, 0, 200), 'invalid'),
                (1, lambda p: p.begin(1, 'GET', 3, 0), 'invalid'),
                (2, lambda p: p.returned(2, True, 200), 'invalid'),
                (2, lambda p: p.returned(2, 1, 600), 'invalid'),
                (2, lambda p: p.finish(200), 'invalid'),
                (2, lambda p: p.retire(), 'gap')):
            p = Prefixes(MODEL, EXTRA)
            p.begin(1, 'POST', 1, 0)
            self.assertTrue(p.finish(200))
            action(p)
            self.assertFalse(p.states)
            answer = p.begin(tick + 5, 'GET', 1, 0)
            self.assertEqual((answer.reason, answer.mask, answer.owners), (reason, ALL, 0))
            self.assertFalse(p.finish(200))
        p = Prefixes(MODEL, EXTRA)
        p.begin(1, 'GET', 1, 0)
        self.assertFalse(p.returned(2, 1, 200))
        self.assertEqual(p.reason, 'invalid')

    def test_no_free_owner(self):
        p = Prefixes(MODEL, EXTRA)
        for tick in range(2):
            p.begin(tick, 'GET', tick, 0)
            self.assertTrue(p.finish(None))
        answer = p.begin(2, 'GET', 42, 0)
        self.assertEqual((answer.reason, answer.mask), ('conflict', ALL))
        self.assertFalse(p.returned(3, 0, 200))

    def test_capacity_limit_is_inclusive_and_sticky(self):
        for bad in (0, 257, 1.0, False):
            with self.assertRaises(ValueError):
                Prefixes(MODEL, EXTRA, capacity=bad)
        p = Prefixes(MODEL, EXTRA)
        # Every pair can be assigned in two ways. Different resources keep
        # all 2**8 histories distinct even though both status codes match.
        for i in range(8):
            for j in (0, 1):
                p.begin(4*i+j, 'GET', 2*i+j, 0)
                self.assertTrue(p.finish(200))
            self.assertTrue(p.returned(4*i+2, 0, 200))
            self.assertTrue(p.returned(4*i+3, 1, 200))
        answer = p.begin(32, 'GET', 16, 0)
        self.assertEqual((answer.states, answer.reason), (256, 'available'))
        self.assertFalse(p.finish(200))
        self.assertFalse(p.states)
        self.assertFalse(p.returned(33, 1, 200))
        later = p.begin(34, 'GET', 3, 1)
        self.assertEqual((later.mask, later.states, later.reason), (ALL, 0, 'capacity'))

    def test_bounded_history(self):
        p = Prefixes(MODEL, EXTRA)
        p.begin(0, 'POST', 1, 0)
        self.assertTrue(p.finish(404))
        history = []
        for i in range(HISTORY+3):
            result = p.begin(2*i+1, 'GET', i, 0)
            if i == HISTORY+2:
                self.assertEqual(result.mask, forward(tuple(history), ('GET', i, 0)))
            self.assertTrue(p.finish(200))
            self.assertTrue(p.returned(2*i+2, 0, 200))
            history.append(('GET', i, 0, 200))
        self.assertEqual(len(p.states), 1)
        lane = next(iter(p.states))[0]
        self.assertEqual(len(lane.history), HISTORY)
        self.assertEqual(lane.history[0][1], 3)
