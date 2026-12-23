import json
import unittest

import replay


def event(stamp, idx, **kw):
    return dict(eventID=idx, eventTime=f'2025-01-01T00:00:{stamp:02d}Z',
                eventSource=replay.TARGET[0], eventName=replay.TARGET[1], **kw)


class Transfer(unittest.TestCase):
    def test_duplicates(self):
        a,b = event(2, 1),event(1, 2)
        self.assertEqual(replay.deduplicate([a, b, a]), [b, a])
        with self.assertRaises(ValueError):
            replay.deduplicate([a, dict(a, should_sample=True)])

    def test_no_current_error_or_label(self):
        key = replay.TARGET
        tables = ({(): [1, 0]}, {key: [1, 3]},
                  {(*key, False, False): [0, 2], (*key, True, True): [2, 0]})
        rows = [event(1, 1, should_sample=True), event(1, 2, should_sample=False, errorCode='x'),
                event(2, 3, should_sample=False)]
        expected = [(1, 1, 1, 0, 1, 1, 2, 1)]*2 + [(1, 1, 1, 0, 1, 0, 2, 0)]
        self.assertEqual(list(replay.decisions(tables, rows)), expected)
        altered = [dict(x, should_sample=not x['should_sample']) for x in rows]
        self.assertEqual(list(replay.decisions(tables, altered)), expected)

    def test_cut(self):
        a = event(1, 1, label=replay.ROLES[0])
        b = dict(event(1, 2, label=replay.ROLES[1]), eventTime='2025-01-12T00:00:00Z')
        self.assertEqual(replay.freeze([a, b]), replay.freeze([a]))

    def test_snapshot(self):
        raw = json.loads(replay.SAVED.read_text(encoding='utf-8'))
        out = replay.evaluate(raw)
        self.assertEqual(out['all']['totals'], [2585, 21494])
        self.assertEqual(out['known']['totals'], [53, 8101])
        self.assertEqual(out['target']['seen_history'], [12, 12])
        for r in replay.RULES:
            self.assertEqual(out['target']['scores'][r], [[12, 0, 0], [0, 12, 0]])
            for y in range(2):
                counts = [sum(pair) for pair in zip(out['known']['scores'][r][y],
                                                     out['unseen']['scores'][r][y])]
                self.assertEqual(out['all']['scores'][r][y], counts)
        for pop in out.values():
            self.assertFalse(pop['passing'])
        raw['patterns'][0][-1] += 1
        with self.assertRaises(ValueError):
            replay.evaluate(raw)
