from types import SimpleNamespace
import json
import unittest

import prefix238 as p
import window238 as w


class Availability(unittest.TestCase):
    def test_strict_boundary(self):
        d = SimpleNamespace(chosen=9, arrived=1)
        r = SimpleNamespace(used=12,done=13,probe1=7,probe2=9)
        self.assertEqual(w.window(7,9,d,r),'possible')
        self.assertIsNone(w.window(9,9,d,r))
        self.assertEqual(w.window(8,9,d,r),'no_probe')
        d.arrived = 9
        self.assertEqual(w.window(7,9,d,r),'no_room')
        d.arrived, r.done = 2, w.g.LIMIT
        self.assertEqual(w.window(7,9,d,r),'no_room')

    def test_no_return_or_future_in_truncated_input(self):
        def event(stamp):
            return dict(source='http', target='local', received_s=stamp, method='GET',
                        path='x', request_id='1', server_session_before_id='old',
                        status=200,server_session_after_id='next')
        log = dict(events=[event(1),event(2),event(3)],clients=[dict(time_s=t) for t in (1,2,3)],
                   mutations=[dict(received_s=2)])
        cropped = p.truncated(log,2_000_000_000)
        self.assertEqual(len(cropped['events']),2)
        self.assertIn('status',cropped['events'][0])
        self.assertNotIn('status',cropped['events'][1])
        self.assertNotIn('server_session_after_id',cropped['events'][1])
        self.assertEqual(cropped['clients'],[dict(time_s=1)])
        self.assertFalse(cropped['mutations'])

    def test_prefix_denominators(self):
        result = json.loads(p.DEST.read_bytes())
        self.assertIsNone(result['corporate'])
        self.assertIsNone(result['original_timeliness'])
        self.assertIsNone(result['independent_owner'])
        self.assertEqual(result['truncated']['cuts'],72)
        count = result['clocks']['n']
        self.assertEqual(count,6088)
        self.assertEqual(result['equal_mask_pairs'],4*count)
        for k,r in result['summary'].items():
            self.assertEqual(r['totals']['n'],count)
            self.assertEqual(sum(q['n'] for q in r['phases']),count)
            if k.endswith('/trusted_previous_key'):
                for tag in ('changed_main','changed_fixed'):
                    self.assertEqual(r['totals'][tag],0)


if __name__ == '__main__':
    unittest.main()
