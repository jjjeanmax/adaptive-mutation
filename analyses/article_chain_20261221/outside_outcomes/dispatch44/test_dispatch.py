"""Synthetic edge cases and offline tests against aggregate counts only."""
import json
import unittest

import dispatch as d


A = 'i-' + '0'*17
B = 'i-' + '1'*17


def event(when, op, **extra):
    return dict(eventSource=op[0], eventName=op[1], eventTime=f'2020-01-01T00:{when//60:02}:{when%60:02}Z',
                label=d.aws.ROLES[0], **extra)


def target(when, name=A, suffix=A, created=2):
    stamp = event(created, d.ISSUE)['eventTime']
    uid = dict(type='AssumedRole', arn='mock/'+name, principalId='sample:'+suffix,
               sessionContext={'attributes': {'creationDate': stamp}}, accessKeyId='mock')
    return event(when, d.TARGET, userIdentity=uid)


def dispatch(when, nodes, **extra):
    return event(when, d.DISPATCH, requestParameters={'instanceIds': nodes}, **extra)


def grant(when, name=A):
    return event(when, d.ISSUE, responseElements={
        'credentials': {'accessKeyId': 'mock'}, 'assumedRoleUser': {'assumedRoleId': 'sample:'+name}})


class Dispatch(unittest.TestCase):
    def assertBoth(self, records, expected):
        for indexed in (True, False):
            with self.subTest(indexed=indexed):
                self.assertEqual(list(d.observe(records, indexed)), expected)

    def test_strict_prefix_and_duplicates(self):
        items = [target(80), dispatch(80, [A]), dispatch(20, [A, A, B]), dispatch(19, [A]),
                 dispatch(81, [A]), dispatch(79, [B]), dispatch(79, [A], errorCode='failure')]
        self.assertBoth(items, [((d.ONE, d.SEVERAL, d.SEVERAL), True)])
        self.assertBoth([target(80), dispatch(80, [A]), dispatch(81, [A])],
                        [((d.NONE,)*3, True)])

    def test_distinct_sends_at_identical_seconds(self):
        self.assertBoth([dispatch(10, [A]), dispatch(10, [A, B]), target(11)],
                        [((d.SEVERAL,)*3, False)])

    def test_mismatch_and_absent_identifiers(self):
        self.assertBoth([dispatch(10, [A]), event(11, d.TARGET), target(11, suffix=B),
                         target(11, name='invalid', suffix='invalid')], [((d.NO_LINK,)*3, False)]*3)
        self.assertBoth([dispatch(10, A), target(11)], [((d.NONE,)*3, False)])

    def test_label_current_outcome_and_future_irrelevant(self):
        r = target(80)
        r2 = dict(r, label=d.aws.ROLES[1], errorCode='failure', sourceIPAddress='other')
        self.assertEqual(list(d.observe([r])), list(d.observe([r2, dispatch(90, [A])])))
        self.assertEqual(d.chronology([r, dispatch(90, [A])])['by_role'][0]['later_only'], 1)

    def test_diagnostics_and_thresholds(self):
        self.assertEqual([d.predictions(i) for i in range(4)],
                         [(2, 2, 2), (1, 2, 2), (0, 0, 0), (0, 0, 2)])
        self.assertTrue(d.passes([16, 1, 3]))
        for row in ([0, 0, 0], [15, 0, 5], [16, 2, 2]):
            self.assertFalse(d.passes(row))

    def test_coverage_strict_concurrent_ambiguous_mismatch(self):
        for grants, category in (([grant(2)], 'one_earlier'), ([grant(2)]*2, 'many_earlier'),
                                 ([grant(2, B)], 'partial_mismatch'), ([grant(3)], 'absent')):
            c = d.coverage(grants + [target(4)], False)['by_role'][0]
            self.assertEqual(c[category], 1)
        self.assertEqual(d.coverage([grant(2), target(2)], False)['by_role'][0]['concurrent_only'], 1)
        self.assertEqual(d.coverage([grant(2), target(1)], False)['by_role'][0]['absent'], 1)

    def test_implicit_context_not_execution_link(self):
        r = target(80)
        self.assertFalse(d.explicit(r))
        self.assertTrue(d.explicit(dict(r, requestParameters={'jobId': 'sample'})))

    def test_malformed_aggregates(self):
        saved = json.loads(d.SAVED.read_text(encoding='utf-8'))
        saved['digests'][0] = ''
        with self.assertRaises(ValueError):
            d.report(saved)
        for pattern in ([0, 1, 1, 0, 1, 2, 1, 0, 1], [1, 0, 0, 0, 0, 0, 0, 1, 1]):
            with self.assertRaises(ValueError):
                d.evaluate([pattern], 'all', 60)

    def test_offline_results(self):
        saved = json.loads(d.SAVED.read_text(encoding='utf-8'))
        result = d.report(saved)
        for tests in result.values():
            self.assertEqual(tests['60'], tests['300'])
            self.assertEqual(tests['60'], tests['3600'])
            self.assertEqual(tests['60']['passing'], [])
        self.assertEqual(result['next5']['60']['scores']['binary'], [[0, 2, 1], [3, 0, 0]])
        self.assertEqual(result['all']['60']['counts'], [[51, 42, 0, 0, 0], [0, 3, 0, 0, 0]])
        self.assertEqual(saved['chronology']['by_role'][0]['later_only'], 38)
        self.assertEqual(sum(r['one_earlier'] for r in saved['aws']['by_role']), 0)
        self.assertEqual(sum(r['concurrent_only'] for r in saved['ariel']['by_role']), 18)
