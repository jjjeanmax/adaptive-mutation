"""Streaming contracts on invented observation records only."""
from io import BytesIO, StringIO
import json
import unittest

import observe195
import observe195b
from test_hint194 import example
from test_review186 import rows


def replay(data, module=observe195):
    sink = StringIO()
    module.run(BytesIO(rows(data)), sink, 1)
    return [json.loads(x) for x in sink.getvalue().splitlines()]


class Stream(unittest.TestCase):
    def test_exact_parent_and_no_current_closure(self):
        data = example()
        parent = replay(data, observe195.base)
        sink = StringIO()
        def feed():
            for i, line in enumerate(rows(data).splitlines(keepends=True)):
                if i%2:
                    self.assertEqual(len(sink.getvalue().splitlines()), (i+1)//2)
                yield line
        observe195.run(feed(), sink, 1)
        result = replay(data)
        for old, new in zip(parent, result, strict=True):
            self.assertEqual(old, {k:new[k] for k in old})
            self.assertEqual(set(new['changes']), set(observe195.RULES))
        data[7]['resources'][0]['resource'] = 122
        self.assertEqual(result[:4], replay(data)[:4])

    def test_unknown_assignment_breaks_change_history(self):
        data = example()
        data[8]['assignments'] = []
        last = replay(data)[-1]
        self.assertFalse(last['bound'])
        self.assertFalse(any(last['changes'].values()))
        self.assertEqual(last['mask'], last['candidate'])
        self.assertEqual(last['candidate'], 63)

    def test_gap_profile_preserves_all_parent_masks(self):
        data = example()
        original = replay(data)
        data[4]['gap'] = True
        result = replay(data, observe195b)
        self.assertEqual([x['mask'] for x in result], [x['mask'] for x in original])
        self.assertEqual(set(result[0]['changes']), set(observe195b.NAMES))
        data[4]['gap'] = 1
        with self.assertRaises(ValueError):
            replay(data, observe195b)

    def test_reject_reference_input(self):
        data = example()
        data[0]['calls'][0]['phase'] = 1
        with self.assertRaises(ValueError):
            replay(data)
