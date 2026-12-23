"""Event chronology, no test label inputs, and exact comparison counts."""
import json
import unittest

import history as h


def event(second, service='svc', who='worker', account='example', failed=False):
    row = dict(eventTime=f'2020-01-01T00:{second//60:02}:{second%60:02}Z',
               eventSource=service, eventName='read',
               userIdentity=dict(type='test', principalId=who, accountId=account))
    if failed:
        row['errorCode'] = 'example'
    return row


class HistoryTests(unittest.TestCase):
    def test_strict_minute_across_services(self):
        rows = [event(0, service='other', failed=True), event(0), event(60), event(61)]
        features = [f[2][2:] for f in h.features(rows)]
        self.assertEqual(features, [(False, False, False, False)]*2 +
                         [(True, False, True, True), (True, False, True, False)])

    def test_subject_is_scoped_missing_never_reused(self):
        rows = [event(0, failed=True), event(1, account='different'),
                event(2, who=None), event(3, who=None)]
        f = list(h.features(rows))
        self.assertEqual(f[1][2][-2:], (False, False))
        self.assertEqual(f[1][1][-2:], (True, True))
        self.assertIsNone(f[2][2])
        self.assertIsNone(f[3][2])
        self.assertEqual(list(h.outputs(({}, {}), [f[2]]))[0][-1], h.BOTH)

    def test_unscored_roles_in_history_and_cut(self):
        rows = [event(0, failed=True), event(1), event(2)]
        values = list(h.features(rows))
        a, b = h.train(values, [None, 0, 1], values[2][0])
        self.assertEqual(a, {('svc', 'read', True, True): [1, 0]})
        self.assertEqual(b, {('svc', 'read', True, True, True, True): [1, 0]})
        self.assertEqual(list(h.outputs((a, b), values))[-1][-2:], (0, 0))

    def test_future_and_same_second_have_no_effect(self):
        beginning = [event(0), event(1)]
        for extra in (event(1, failed=True), event(2, failed=True)):
            self.assertEqual(list(h.features(beginning)), list(h.features(beginning+[extra]))[:2])
        with self.assertRaises(ValueError):
            list(h.features(beginning[::-1]))

    def test_canonical_matching_and_missing_fields(self):
        a, b = event(1), event(2)
        a['requestParameters'] = dict(x=1, y=2)
        b['requestParameters'] = dict(y=2, x=1)
        def result():
            return h.match([a, b], [0, 1], h.features([a, b]))['other']['request']
        self.assertEqual(result(), [[1, 1, 1]])
        a['requestParameters'] = None
        del b['requestParameters']
        self.assertEqual(result(), [])
        self.assertEqual(h.pairs([[1, 2, 1], [3, 5, 2]]), [3, 7, 12, 32, 7])

    def test_invalid_frequencies(self):
        with self.assertRaises(ValueError):
            h.matrix([[1, 0, 1, 0, 0, 0, 0, 1]], False, 0)
        with self.assertRaises(ValueError):
            h.pairs([[0, 1, 1]])

    def test_pinned_observations(self):
        raw = json.loads(h.SAVED.read_bytes())
        out = h.report(raw)
        self.assertEqual([raw[k]['checked'] for k in ('aws', 'ariel')], [823, 24079])
        self.assertEqual(out['aws']['all'][0]['after'], [48, 0, 3])
        self.assertEqual(out['aws']['all'][1]['shifts'], [[71, 0, 37], [0, 153, 75], [0, 0, 294]])
        self.assertEqual(out['aws']['list'][1]['after'], [0, 3, 0])
        self.assertEqual(out['ariel']['list'][1]['after'], [0, 10, 2])
        self.assertEqual(out['ariel']['all'][1]['shifts'],
                         [[250, 0, 7], [0, 3654, 765], [0, 4, 16814]])
        self.assertEqual(out['ariel']['all'][0]['after'], [16, 0, 2569])
        for item in out.values():
            self.assertEqual(item['matched_list']['service_history'],
                             item['matched_list']['plus_result'])
            for mode in ('list', 'all'):
                for row in item[mode]:
                    self.assertEqual(row['shifts'][1][0], 0)
        self.assertEqual(out['aws']['matched_list']['service_history_gap_seconds'], 993694)
        self.assertEqual(out['ariel']['matched_list']['same_id_gap_seconds'], 2)
        self.assertEqual(out['ariel']['matched_list']['subject_history'], [3, 10, 10, 59, 9])
