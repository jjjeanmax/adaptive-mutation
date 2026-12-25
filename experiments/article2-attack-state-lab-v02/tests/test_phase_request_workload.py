"""Local synthetic registration and completion groups. No external records."""
from itertools import product
from time import perf_counter_ns
import unittest
from unittest.mock import patch

import phase_request_workload as w
from phase_request_history import ALL, Completion, Query
from phase_request_tasks import Assignment, Call, Decision, Scope


MONITOR = w.Endpoint(1, 7)
OTHER = w.Endpoint(1, 8)
FOREIGN = w.Endpoint(2, 7)


def observer(**kwargs):
    # A previous success gives a q5 singleton in this synthetic table.
    table = {(method, tail): (0, 0, 0, 0, 0, 15)
             for method in (0, 1) for n in (1, 2) for tail in product(range(4), repeat=n)}
    return w.Workloads(([{}, table, {}, {}, {}, {}], 540000), {}, **kwargs)


def item(name, task='a', method='GET', *, version=1, session='s', before='line',
         service=1, target=MONITOR):
    # Identical coarse resource even when the exact monitoring address differs.
    q = Query(name, before, 9, method)
    return w.Intake(Call(Scope(session, task, version), q, service), target)


def begin(state, tick, *items):
    return state.begin(tick, items, [Assignment(x.call, 0, 1000) for x in reversed(items)])


def result(x, status=200, *, observed=True, after=None):
    q = x.call.query
    return Completion(q, after or q.before, status, observed), None


def flags(reading):
    return reading.repeated, reading.polling, reading.linked


class WorkloadTests(unittest.TestCase):
    def chain(self, *, post=202, monitor=MONITOR, post_note=True, first=200,
              observed=True, continuing=True, after='line'):
        state = observer()
        a = item('post', method='POST', target=OTHER)
        b = item('get')
        self.assertEqual(flags(begin(state, 1, a)[0]), (False, False, False))
        notes = [w.Observation('post', False, monitor)] if post_note else []
        self.assertTrue(state.finish([result(a, post)], notes, complete=True))
        self.assertEqual(flags(begin(state, 2, b)[0]), (False, False, False))
        notes = [] if continuing is None else [w.Observation('get', continuing)]
        self.assertTrue(state.finish([result(b, first, observed=observed, after=after)],
                                     notes, complete=True))
        return state

    def test_only_polling_may_add_q0_and_never_erase_any_bit(self):
        for mask in range(1, ALL + 1):
            d = Decision(mask, True, 'verified')
            for repeat, poll, link in ((False, False, False), (True, False, False),
                                       (True, True, False), (True, True, True)):
                r = w.Reading(d, repeat, poll, link)
                self.assertEqual(r.mask, mask | int(poll))
                self.assertEqual(r.original.mask, mask)

    def test_link_requires_explicit_same_origin_exact_monitor(self):
        for monitor in (MONITOR, None, OTHER, FOREIGN):
            with self.subTest(monitor=monitor):
                r, = begin(self.chain(monitor=monitor), 3, item('again'))
                self.assertEqual(flags(r), (True, True, monitor == MONITOR))
                self.assertEqual((r.original.mask, r.mask), (32, 33))

    def test_repeat_without_polling_does_not_change_mask(self):
        for changes in (dict(post=200), dict(post=204), dict(post_note=False),
                        dict(first=204), dict(first=205),
                        dict(continuing=False), dict(continuing=None)):
            with self.subTest(changes=changes):
                state = self.chain(**changes)
                x = item('again')
                r, = begin(state, 3, x)
                self.assertEqual(flags(r), (True, False, False))
                self.assertEqual(r.mask, r.original.mask)
                self.assertTrue(state.finish([result(x)], [w.Observation('again', True)],
                                             complete=True))
                self.assertFalse(begin(state, 4, item('next'))[0].polling)

    def test_current_failure_or_unobserved_status_cannot_rewrite_prior_reading(self):
        for status, observed in ((503, True), (200, False)):
            state = self.chain()
            x = item('again')
            r, = begin(state, 3, x)
            self.assertEqual((flags(r), r.mask), ((True, True, True), 33))
            self.assertTrue(state.finish([result(x, status, observed=observed)],
                                         [w.Observation('again', True)], complete=True))
            self.assertEqual(flags(begin(state, 4, item('next'))[0]), (False,) * 3)
            self.assertEqual((flags(r), r.mask), ((True, True, True), 33))

    def test_changed_task_version_or_lineage_does_not_borrow_history(self):
        for change in (dict(task='b'), dict(session='else'), dict(version=2),
                       dict(before='unrelated'), dict(service=2), dict(target=OTHER),
                       dict(target=FOREIGN), dict(method='POST')):
            with self.subTest(change=change):
                r, = begin(self.chain(), 3, item('next', **change))
                self.assertEqual(flags(r), (False,) * 3)
                self.assertEqual(r.mask, r.original.mask)
        # A server-confirmed key change follows the new line, never the old one.
        r, = begin(self.chain(after='new'), 3, item('next', before='new'))
        self.assertEqual(flags(r), (True,) * 3)
        stale, = begin(self.chain(after='new'), 3, item('stale'))
        self.assertFalse(stale.original.bound)
        self.assertEqual(stale.mask, ALL)

    def test_simultaneous_calls_clear_only_their_own_chain(self):
        state = observer()
        for tick, method, status in ((1, 'POST', 202), (2, 'GET', 200)):
            calls = [item(task + str(tick), task, method) for task in 'ab']
            begin(state, tick, *calls)
            notes = [w.Observation(x.call.query.request, method == 'GET', MONITOR)
                     for x in calls]
            self.assertTrue(state.finish([result(x, status) for x in reversed(calls)], notes,
                                         complete=True))
        group = [item('left'), item('single', 'b'), item('right')]
        a, b, c = begin(state, 3, *group)
        self.assertEqual([flags(r) for r in (a, b, c)], [(False,)*3, (True,)*3, (False,)*3])
        notes = [w.Observation(x.call.query.request, True) for x in group]
        self.assertTrue(state.finish([result(x) for x in reversed(group)], notes, complete=True))
        a, b = begin(state, 4, item('a4'), item('b4', 'b'))
        self.assertEqual((flags(a), flags(b)), ((False,)*3, (True,)*3))

    def test_missing_or_late_assignment_cannot_confirm_polling(self):
        x = item('again')
        for proofs in ([], [Assignment(x.call, 3, 5)], [Assignment(x.call, 0, 3)]):
            state = self.chain()
            r, = state.begin(3, [x], proofs)
            self.assertEqual(r, w.Reading(Decision()))
            self.assertTrue(state.finish([result(x)], [], complete=True))
            self.assertFalse(begin(state, 4, item('other'))[0].original.bound)

    def test_unknown_post_status_does_not_authorize_later_poll_inference(self):
        state = observer()
        post = item('start', method='POST')
        begin(state, 1, post)
        self.assertTrue(state.finish([result(post, 202, observed=False)],
                                     [w.Observation('start', True, MONITOR)], complete=True))
        get = item('first')
        begin(state, 2, get)
        self.assertTrue(state.finish([result(get)], [w.Observation('first', True)], complete=True))
        self.assertEqual(flags(begin(state, 3, item('again'))[0]), (True, False, False))

    def test_same_time_or_incomplete_preceding_group_cannot_be_read(self):
        for finish in (True, False):
            state = self.chain()
            x = item('again')
            r, = begin(state, 3, x)
            if finish:
                self.assertTrue(state.finish([result(x)], [w.Observation('again', True)],
                                             complete=True))
            blocked, = begin(state, 3 if finish else 4, item('future'))
            self.assertFalse(blocked.original.bound)
            self.assertEqual((flags(blocked), blocked.mask), ((False,)*3, ALL))
            self.assertEqual((flags(r), r.mask), ((True,)*3, 33))

    def test_workload_budget_includes_outer_processing(self):
        for delta in (-1, 0):
            state = self.chain()
            start = perf_counter_ns()
            with patch.object(w, 'perf_counter_ns', side_effect=[start, start+w.LIMIT+delta]):
                r, = begin(state, 3, item('again'))
            if delta < 0:
                self.assertEqual(flags(r), (True,)*3)
            else:
                self.assertEqual(r, w.Reading(Decision(ALL, True, 'expired')))
                self.assertFalse(state.base.valid)

    def test_malformed_duplicate_and_foreign_observations_stop_stream(self):
        good = w.Observation('again', True)
        for notes in ([good, good], [w.Observation('old', True)], [w.Observation('again', 1)],
                      [w.Observation('again', True, w.Endpoint(True, 7))]):
            state = self.chain()
            x = item('again')
            begin(state, 3, x)
            self.assertFalse(state.finish([result(x)], notes, complete=True))
            self.assertFalse(begin(state, 4, item('next'))[0].original.bound)


if __name__ == '__main__':
    unittest.main()
