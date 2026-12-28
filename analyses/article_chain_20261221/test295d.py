import json
import unittest

import study295d as d


def stream(times=(0, 4, 8, 12, 16), *, late=-1, drop=-1, error=-1, changed=-1,
           other=-1, separate=-1, unknown=-1, no_current=False):
    acks = []
    for i, t in enumerate(times):
        key = 'A' if i in (0, 3, 4) else 'C' if i == separate else 'B'
        kind = (d.CATALOG, d.FORWARD, d.READ_REMOTE, d.CATALOG, d.CATALOG)[i]
        token = str(i)
        call = d.Call(token, key, 'GET' if kind != d.FORWARD else 'POST',
                      int(i == other), 0 if i == unknown else kind)
        available = tuple(a for a in acks if a.stamp < t)
        acks = [a for a in acks if a.stamp >= t]
        yield t, call, available
        if i == 4 and no_current:
            raise AssertionError('read current result before decision')
        after = 'new' if i == changed else key
        yield d.Result(token, after, None if i == error else 200, False), None
        if i != drop:
            acks.append(d.Seen(token, after, times[i+1] if i == late else t+1))


class Causality(unittest.TestCase):
    def test_decision_before_result(self):
        decisions = d.observe(stream(no_current=True))
        self.assertEqual([next(decisions) for _ in range(5)], [False]*4+[True])

    def test_window(self):
        for dt in (d.WINDOW, d.WINDOW + 1):
            self.assertEqual(list(d.observe(stream((0, 4, 8, 12, dt))))[-1], dt == d.WINDOW)

    def test_strict_separation_on_every_join(self):
        for i in range(4):
            with self.subTest(i=i):
                self.assertFalse(any(d.observe(stream(late=i))))

    def test_positive_evidence_only(self):
        for cause in ('drop', 'error', 'changed', 'other', 'unknown'):
            for i in range(4):
                with self.subTest(cause=cause, i=i):
                    self.assertFalse(any(d.observe(stream(**{cause: i}))))
        self.assertFalse(any(d.observe(stream(unknown=4))))

    def test_same_other_key(self):
        self.assertFalse(any(d.observe(stream(separate=2))))

    def test_no_response_at_decision_time(self):
        def malformed():
            yield 1, d.Call('x', 'a', 'GET', 1, 2), ()
            yield d.Result('x', 'a', 200, False), None
            yield 2, d.Call('y', 'a', 'GET', 1, 2), (d.Seen('x', 'a', 2),)
        with self.assertRaises(ValueError):
            list(d.observe(malformed()))


class Routine(unittest.TestCase):
    def test_order_changes_flag(self):
        for order in ('ABABA', 'BBAAA', 'ABBAA'):
            self.assertEqual(tuple(d.observe(d.ordinary(order, (4, 5), 10))),
                             (False,)*4+(order == 'ABBAA',))

    def test_control_counts(self):
        stats = d.controls()
        self.assertEqual(stats['total'], dict(schedules=450, events=2250, false=16,
                                              last_A_false=16))
        self.assertEqual(stats['by_order']['ABBAA']['false'], 16)
        self.assertEqual(stats['by_step_ns']['63000000']['false'], 0)
        for code in ('44', '45', '54', '55'):
            self.assertEqual(stats['by_types'][code]['false'], 4)

    def test_saved_aggregates(self):
        data = json.loads(d.OUT.read_text(encoding='utf-8'))
        self.assertEqual(data['controls'], d.controls())
        self.assertEqual(set(data['archive']), set(d.cap.MODES))
        for row in data['archive'].values():
            self.assertEqual(row['events'], 6088)
            self.assertEqual(row['pairs'], 3)
            for view in ('primary', 'ordered'):
                self.assertEqual(sum(row['phases'][view]), row['hits'])
        clean = data['archive']['clean']
        self.assertEqual(clean['phases']['primary'], [1, 0, 0, 8, 0, 0])
        self.assertEqual(clean['phases']['ordered'], [0, 0, 0, 9, 0, 0])
        self.assertEqual(clean['positive'], 0)


if __name__ == '__main__':
    unittest.main()
