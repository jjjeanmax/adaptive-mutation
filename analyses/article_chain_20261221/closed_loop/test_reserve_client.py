"""Exercise the actual HTTP loopback client, including hidden preparation reads."""
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from reservation.client import Client


class ClientTests(TestCase):
    def collect(self, action, keep='e', after='same', proactive=False, gap=False):
        api = Client()
        job = dict(kind='find', history='es', change=False, destination='left', keep=keep,
                   after=after, proactive=proactive, retry='wait', target=uuid4().hex, gap=gap)
        try:
            with patch.object(api, 'http', wraps=api.http) as requests:
                info = api.prepare(uuid4().hex, job)
                self.assertNotIn('proposal', info)
                self.assertEqual(info['target'], job['target'])
                flag = 's' if keep == 'e' else 'e'
                self.assertEqual(requests.call_args.args[1:], ('advertise', flag))
                self.assertEqual(info['refresh'], [] if gap else [[flag, 200]])
                applied = api.apply(action, info['version'])
                self.assertEqual(applied['applied'], action)
                rows = []
                for i in range(1, 5):
                    requests.reset_mock()
                    item = api.step(i)
                    row = item['row']
                    self.assertEqual(row['slot'], i)
                    self.assertGreaterEqual(row['work']['total'], row['work']['elapsed'])
                    calls = [c.args[1:] for c in requests.call_args_list]
                    self.assertEqual(calls[0] == ('directory', 0), item['work_refresh'])
                    if row['task']['status'] == 'renewed':
                        self.assertEqual(calls[-1], ('directory', 0))
                    else:
                        self.assertEqual([x for what, x in calls if what == 'advertise'], item['lookups'])
                    rows.append(item)
                return rows
        finally:
            api.close()

    def test_wait_then_resume(self):
        for keep, action in [('e', 'aE'), ('s', 'aS')]:
            rows = self.collect(action, keep=keep, gap=True)
            self.assertEqual([r['row']['task']['status'] for r in rows], [410, 'renewed', 200, 200])
            self.assertEqual(rows[1]['lookups'], ['e', 's'])
            self.assertEqual([r['row']['work']['status'] for r in rows], [410, 200, 200, 200])
            self.assertEqual([r['work_refresh'] for r in rows], [False, True, False, False])
            self.assertEqual(rows[-1]['row']['task']['part'], 2)

    def test_changed_dependency_and_proactive_refresh(self):
        for after, flags in [('flip', ['e']), ('both', ['e', 's'])]:
            rows = self.collect('aE', after=after, proactive=True)
            self.assertEqual([r['lookups'] for r in rows], [flags, flags, flags, []])
            self.assertEqual([r['row']['task']['status'] for r in rows], [200, 200, 200, 'done'])
            self.assertEqual([r['work_refresh'] for r in rows], [True, False, False, False])
            self.assertTrue(all(r['row']['work']['status'] == 200 for r in rows))
        rows = self.collect('aS', after='flip', proactive=True)
        self.assertEqual(rows[0]['row']['task']['status'], 410)

    def test_hold_needs_no_refresh(self):
        rows = self.collect('a0', proactive=True)
        self.assertFalse(any(r['work_refresh'] for r in rows))
        self.assertEqual([r['lookups'] for r in rows], [['s'], ['s'], ['s'], []])
