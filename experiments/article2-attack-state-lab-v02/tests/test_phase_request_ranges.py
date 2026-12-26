"""Passive range summaries use only committed observations on the same lineage."""
from itertools import product
from random import Random
import unittest

from phase_request_history import ALL, LIMIT, Query
from phase_request_indexed import Observer as Indexed
from phase_request_ranges import Observer, Run, Path, Reading, forecast
from phase_request_recovery import Missing
from phase_request_resilient import Hint
from phase_request_series import Link
from test_phase_request_projected import create, item
from test_phase_request_continuity import tables, freq, Parent, Model


def completions(method, rows):
    # Object names are local to hosts. Four choices suffice at saturation.
    choices = (range(4) if obj is None else (obj,) for _, obj in rows)
    hosts = [h for h, _ in rows]
    return {(method, min(4, len(rows)), min(4, len(set(zip(hosts, objects)))),
             min(4, len(set(hosts)))) for objects in product(*choices)}


class Possibilities(unittest.TestCase):
    def test_exact_counts_against_all_completions(self):
        alphabet = tuple(product((1, 2), (None, 0, 1)))
        for size in range(1, 5):
            for rows in product(alphabet, repeat=size):
                method = size % 2
                state = Run(method)
                for host, obj in rows:
                    state = state.add(host, obj)
                options = state.options()
                self.assertEqual(len(options), len(set(options)))
                self.assertEqual(set(options), completions(method, rows), rows)

    def test_cap_after_distinct_hosts_and_objects(self):
        for rows, hosts in (([(v, None) for v in range(8)], 4),
                            ([(0, v) for v in range(8)], 1)):
            run = Run(1)
            for pair in rows:
                run = run.add(*pair)
            self.assertEqual(run.options(), ((1, 4, 4, hosts),))


class Ranges(unittest.TestCase):
    def assert_baseline(self, answer):
        self.assertEqual(len(answer), 6)
        self.assertEqual(answer[3:], (answer[2],)*3)

    def test_no_same_tick_hint_then_closed_fallback(self):
        first = Hint('0', 'a', 'GET', 1)
        second = item(1, 2, method='POST')
        for calls in ((first, second), (second, first)):
            obs = create(Observer)
            for answer in obs.begin(0, calls, complete=True):
                self.assert_baseline(answer)
            self.assertTrue(obs.finish((Link('0','a'), Link('1','a'))))
        obs = create(Observer)
        self.assert_baseline(obs.begin(0, (first,), complete=True)[0])
        self.assertTrue(obs.finish((Link('0', 'a'),)))
        answer, = obs.begin(1, (second,), complete=True)
        self.assertEqual(answer, (ALL, ALL, ALL, 2, 2, 2))
        self.assertTrue(obs.finish((Link('1','a'),)))

    def test_quiet_refinement_excluded_in_active_only_arm(self):
        obs = Observer(*tables(fallback=freq(10,0)), (10,)*5)
        obs.begin(0, (Hint('0', 'a', 'GET', 1),), complete=True)
        self.assertFalse(obs.hidden or obs.range_paths)
        self.assertTrue(obs.finish((Link('0','a'),)))
        self.assertEqual(obs.hidden['a'], {1})
        answer, = obs.begin(1, (item(1, 2, method='POST'),), complete=True)
        self.assertEqual(answer, (ALL, ALL, ALL, 1, ALL, 1))
        self.assertFalse(obs.finish((Link('unknown','b'),)))
        self.assertFalse(obs.hidden or obs.range_paths or obs.readings)

    def test_missing_remains_disabled_after_key_rotation(self):
        obs = create(Observer)
        seq = ((Missing('0','a'),'b'), (Hint('1','b','GET',1),'c'),
               (item(2, 2, method='POST', key='c'),'d'))
        for t, (call, after) in enumerate(seq):
            output, = obs.begin(t, (call,), complete=True)
            self.assert_baseline(output)
            self.assertTrue(obs.finish((Link(str(t), after),)))
            self.assertEqual(obs.range_paths, {after: None})
            self.assertEqual(obs.hidden, {after: set()})

    def test_renamed_lineage_does_not_inform_unrelated_one(self):
        obs = create(Observer)
        obs.begin(0, (Hint('0', 'a', 'GET', 1),), complete=True)
        self.assertTrue(obs.finish((Link('0', 'b'),)))
        left = item(1, 2, method='POST', key='b')
        right = item(2, 2, method='POST', key='c')
        first, other = obs.begin(1, (left, right), complete=True)
        self.assertEqual(first[3], 2)
        self.assert_baseline(other)
        self.assertTrue(obs.finish((Link('2','c'), Link('1','b'))))
        self.assertEqual(obs.begin(2, (item(3, key='a'),), complete=True), ((ALL,)*6,))
        self.assertFalse(obs.valid)

    def test_missing_interrupts_only_its_own_lineage(self):
        obs = create(Observer)
        obs.begin(0, (Hint('x', 'a', 'GET', 1), Hint('y', 'b', 'GET', 1)), complete=True)
        self.assertTrue(obs.finish((Link('x','a'), Link('y','b'))))
        missing, = obs.begin(1, (Missing('1','a'),), complete=True)
        self.assert_baseline(missing)
        self.assertTrue(obs.finish((Link('1','a'),)))
        calls = (item(2, 2, method='POST'), item(3, 2, method='POST', key='b'))
        interrupted, active = obs.begin(2, calls, complete=True)
        self.assert_baseline(interrupted)
        self.assertEqual(active[3], 2)

    def test_invalid_group_never_partially_commits(self):
        hint = Hint('0','a','GET',1)
        call = item(4, 2, method='POST')
        for group, complete in (((hint,), False), ((hint, hint), True),
                                ((hint, Hint('1','a','GET',1,1)), True),
                                ((hint, item(1), item(2)), True)):
            obs = create(Observer)
            self.assertEqual(obs.begin(0, group, complete=complete), ((ALL,)*6,)*len(group))
            self.assertFalse(obs.finish((Link('0','a'),)))
            self.assertEqual(obs.begin(1, (call,), complete=True), ((ALL,)*6,))
            self.assertFalse(obs.valid)
        for link in (Link('wrong','a'), Link('0','')):
            obs = create(Observer)
            obs.begin(0, (hint,), complete=True)
            self.assertFalse(obs.finish((link,)))
            self.assertEqual(obs.begin(1, (call,), complete=True), ((ALL,)*6,))
            self.assertFalse(obs.valid)

    def test_baseline_parity_with_rotations_ties_and_loss(self):
        random = Random(178)
        observer, reference = create(Observer), create(Indexed)
        keys = ['a', 'b']
        for t in range(50):
            calls, links = [], []
            for side, key in enumerate(keys):
                width = 2 if t % 5 == side else 1
                if width == 1 and t % 7 == side:
                    keys[side] = f'{side}-{t}'
                for j in range(width):
                    req = f'{side}-{t}-{j}'
                    host = random.randrange(3)
                    method = random.choice(('GET','POST'))
                    call = item(req, host, random.randrange(6), method, key)
                    if t == 23 and side == 1:
                        call = Missing(req, key)
                    elif random.random() < .25:
                        call = Hint(req, key, method, host, random.choice((None, True, False)))
                    calls.append(call)
                    links.append(Link(req, keys[side]))
            out = observer.begin(5*t, tuple(calls), complete=True)
            fixed = reference.begin(5*t, tuple(calls), complete=True)
            self.assertEqual(tuple(a[:3] for a in out), fixed)
            for original, answer in zip(fixed, out):
                prior = original[-1]
                union, active, refined = answer[3:]
                self.assertEqual(refined, union if union.bit_count() == 1 and union & prior else prior)
                self.assertEqual(active, prior if refined == 1 else refined)
            for obs in (observer, reference):
                self.assertTrue(obs.finish(tuple(reversed(links))))

    def test_range_age_inclusive_and_expired_window(self):
        old = Path().append(Reading(Query('0','a',None,'GET'), 1, 0))
        def reading(t):
            return Reading(Query('1','a',0,'GET'), 2, t)
        key = next(old.append(reading(1)).inputs())[1][0]
        parent = Parent([{}, {key:freq(0,10)}, {}], [500000]*3)
        obs = Observer(tables()[0], Model(parent, {}, 500000), parent, (10,)*5)
        for t, expected in ((9,2), (10,7), (LIMIT,7), (LIMIT+1,2)):
            value = forecast(obs.backup, obs.limits, (old,), reading(t), (False, True))
            self.assertEqual(value, expected)


if __name__ == '__main__':
    unittest.main()
