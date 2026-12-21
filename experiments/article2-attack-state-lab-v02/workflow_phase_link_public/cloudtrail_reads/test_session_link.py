import json
import unittest

from .session_link import audit, summarize


START = '2025-01-01T10:00:00Z'
NEXT = '2025-01-01T10:00:01Z'


def issue(eid='issue', when=START, key='opaque-a'):
    return {
        'eventID': eid, 'eventSource': 'sts.amazonaws.com', 'eventName': 'AssumeRole',
        'eventTime': when, 'userIdentity': {'type': 'IAMUser'},
        'responseElements': {
            'assumedRoleUser': {'assumedRoleId': 'example-role'},
            'credentials': {'accessKeyId': key},
        },
    }


def read(eid='read', when=NEXT, created=START, principal='example-role'):
    return {
        'eventID': eid, 'eventSource': 's3.amazonaws.com', 'eventName': 'GetObject',
        'eventTime': when,
        'userIdentity': {
            'type': 'AssumedRole', 'principalId': principal, 'accessKeyId': 'opaque-a',
            'sessionContext': {'attributes': {'creationDate': created}},
        },
    }


class SessionLinkTests(unittest.TestCase):
    def test_digest_precedes_decoding(self):
        with self.assertRaisesRegex(ValueError, 'revision'):
            audit(b'not the archive')

    def test_order_and_scenario_do_not_select_a_link(self):
        baseline = summarize([issue(), read()])
        r = dict(read(), attack_name='unused', should_sample=True)
        self.assertEqual(summarize([r, issue()]), baseline)
        self.assertEqual(baseline['assumed_role']['all_three']['strict_unique'], 1)
        self.assertEqual(baseline['s3_get_object_assumed_role']['events'], 1)
        self.assertNotIn('opaque-a', json.dumps(baseline))
        self.assertNotIn('example-role', json.dumps(baseline))

    def test_simultaneous_and_future_do_not_count_as_prior(self):
        same = summarize([issue(), read(when=START)])['assumed_role']
        future = summarize([issue(when=NEXT), read(when=START)])['assumed_role']
        for rule in ('principal', 'principal_created', 'all_three'):
            self.assertEqual(same[rule]['same_second_only'], 1)
            self.assertEqual(same[rule]['strict_unique'], 0)
            self.assertEqual(future[rule]['no_candidate'], 1)

    def test_earlier_and_simultaneous_do_not_double_count(self):
        events = [issue(), issue('other', NEXT, 'opaque-b'), read()]
        cohort = summarize(events)['assumed_role']
        self.assertEqual(cohort['principal']['strict_and_same_second'], 1)
        self.assertEqual(cohort['principal']['strict_unique'], 1)
        self.assertEqual(cohort['principal']['same_second_only'], 0)
        self.assertEqual(cohort['principal_created']['strict_and_same_second'], 0)

    def test_two_issues_in_one_second_resolved_only_by_third_field(self):
        cohort = summarize([issue(), issue('other', key='opaque-b'), read()])['assumed_role']
        self.assertEqual(cohort['principal']['strict_multiple'], 1)
        self.assertEqual(cohort['principal_created']['strict_multiple'], 1)
        self.assertEqual(cohort['all_three']['strict_unique'], 1)
        tied = summarize([issue(), issue('other', key='opaque-b'), read(when=START)])['assumed_role']
        self.assertEqual(tied['principal_created']['same_second_multiple'], 1)
        self.assertEqual(tied['all_three']['same_second_multiple'], 0)

    def test_different_issues_with_same_three_fields_remain_ambiguous(self):
        summary = summarize([issue(), issue('other'), read()])
        self.assertEqual(summary['assumed_role']['all_three']['strict_multiple'], 1)
        self.assertEqual(summary['temporary_id_cross_check_whole_archive']['repeated_id_in_issues'], 1)

    def test_disagreeing_fields_are_not_accepted(self):
        rows = [issue(), read('a', principal='elsewhere'), read('b', created=NEXT),
                read('c', created=NEXT, principal='elsewhere')]
        result = summarize(rows)
        self.assertEqual(result['assumed_role']['all_three']['no_candidate'], 3)
        consistency = result['temporary_id_cross_check_whole_archive']
        for name in ('principal_differs', 'creation_only_differs', 'both_differ'):
            self.assertEqual(consistency[name], 1)
        cohort = summarize([issue(key='opaque-b'), read()])['assumed_role']
        self.assertEqual(cohort['principal_created']['unique_with_different_temporary_id'], 1)
        self.assertEqual(cohort['all_three']['no_candidate'], 1)

    def test_shared_id_requires_different_event_and_recipient(self):
        first = dict(read(), recipientAccountId='recipient-a', sharedEventID='shared')
        second = dict(first, eventID='second')
        third = dict(second, eventID='third', recipientAccountId='recipient-b')
        result = summarize([first, first.copy(), second])
        self.assertEqual(result['duplicate_rows'], 1)
        self.assertEqual(result['all_shared']['distinct_recipient_pairs'], 0)
        result = summarize([first, second, third])
        self.assertEqual(result['all_shared']['distinct_recipient_pairs'], 1)
        self.assertEqual(result['issued_shared']['distinct_recipient_pairs'], 0)
        with self.assertRaisesRegex(ValueError, 'conflicting'):
            summarize([first, dict(first, recipientAccountId='recipient-b')])

    def test_failed_issuance_excluded_and_missing_fields_rejected(self):
        rejected = dict(issue(), errorCode='Denied', responseElements=None)
        self.assertEqual(summarize([rejected, read()])['issues'], 0)
        with self.assertRaisesRegex(ValueError, 'malformed'):
            summarize([issue(), read(principal='')])
        with self.assertRaisesRegex(ValueError, 'UTC'):
            summarize([issue(when='ambiguous'), read()])
