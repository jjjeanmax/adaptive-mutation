"""Aggregate controls; optionally recompute the pinned external archive offline."""
from copy import deepcopy
import json
import os
from pathlib import Path
import unittest

if __package__:
    from . import audit
else:
    import audit


def row(name, identity, second, key='paper', via=True):
    actor = dict(type='AssumedRole', principalId='project-role', accessKeyId='session-hidden',
                 sessionContext=dict(sessionIssuer=dict(principalId='issuer-hidden'),
                                     attributes=dict(creationDate='creation-hidden')))
    if name == 'DetectLabels':
        service = audit.PROCESSOR
        actor.update(accessKeyId='processing-hidden')
        params = dict(image=dict(s3Object=dict(bucket='bucket-hidden', name=key)))
    else:
        service = audit.S3
        params = dict(bucketName='bucket-hidden', key=key)
        if name == 'GetObject' and via:
            actor['invokedBy'] = audit.PROCESSOR
    return dict(eventID=identity, requestID='req-' + identity,
                eventTime=f'2025-01-01T10:00:{second:02d}Z', eventSource=service,
                eventName=name, userIdentity=actor, requestParameters=params,
                awsRegion='region', recipientAccountId='recipient-hidden',
                additionalEventData=dict(bytesTransferredIn=32, bytesTransferredOut=32))


def chain(key='paper'):
    return [row(op, key + str(i), i, key) for i, op in
            enumerate(('PutObject', 'GetObject', 'DetectLabels'))]


class ForbiddenFields(dict):
    def __getitem__(self, key):
        if key in {'attack_name', 'should_sample', 'count_of_same_events', 'userAgent',
                   'sourceIPAddress', 'sharedEventID'}:
            raise AssertionError('unavailable field')
        return super().__getitem__(key)

    def get(self, key, default=None):
        return self[key] if key in self else default


class CloudObjectChecks(unittest.TestCase):
    def test_digest_before_parsing(self):
        with self.assertRaisesRegex(ValueError, 'hash'):
            audit.report(b'changed')

    def test_no_scenario_metadata_or_input_order(self):
        rows = chain() + chain('other')
        expected = audit.summarize(rows)
        changed = [ForbiddenFields(x, attack_name='private', should_sample=True,
                                   count_of_same_events=100, userAgent='hidden',
                                   sourceIPAddress='hidden', sharedEventID='hidden')
                   for x in reversed(rows)]
        self.assertEqual(expected, audit.summarize(changed))
        self.assertNotIn('hidden', json.dumps(expected))
        self.assertNotIn('paper', json.dumps(expected))

    def test_clock_only_stratifies(self):
        rows = chain()
        expected = audit.summarize(rows)
        self.assertEqual(expected.pop('timing')['ordering']['earlier_earlier'], 1)
        for seconds, name in [((0, 0, 0), 'same_same'), ((4, 1, 0), 'later_later')]:
            for r, second in zip(rows, seconds):
                r['eventTime'] = f'2025-01-01T10:00:{second:02d}Z'
            actual = audit.summarize(rows)
            self.assertEqual(actual.pop('timing')['ordering'][name], 1)
            self.assertEqual(expected, actual)

    def test_duplicate_and_conflict(self):
        rows = chain()
        duplicate = deepcopy(rows[1])
        actual = audit.summarize(rows + [duplicate])
        self.assertEqual((actual['archive_rows'], actual['distinct_event_ids'], actual['complete']),
                         (4, 3, 1))
        duplicate['requestParameters']['key'] = 'another'
        with self.assertRaises(ValueError):
            audit.summarize(rows + [duplicate])
        duplicate = dict(rows[1], eventID='changed')
        with self.assertRaises(ValueError):
            audit.summarize(rows + [duplicate])

    def test_service_principal_scope_and_bytes(self):
        for where, field, value in [(0, 'recipientAccountId', 'elsewhere'), (2, 'awsRegion', 'other'),
                                    (1, 'errorCode', 'denied')]:
            rows = chain()
            rows[where][field] = value
            self.assertEqual(audit.summarize(rows)['complete'], 0)
        for field in ('invokedBy', 'principalId'):
            rows = chain()
            rows[1]['userIdentity'][field] = 'other'
            self.assertEqual(audit.summarize(rows)['complete'], 0)
        rows = chain()
        rows[1]['additionalEventData']['bytesTransferredOut'] = 1
        self.assertEqual(audit.summarize(rows)['complete'], 0)
        rows = chain()
        rows[2]['requestParameters']['image']['s3Object']['bucket'] = 'other'
        self.assertEqual(audit.summarize(rows)['complete'], 0)

    def test_duplicate_references_never_resolved_by_time(self):
        for action in ('PutObject', 'DetectLabels'):
            with self.subTest(action=action):
                self.assertEqual(audit.summarize(chain()+[row(action, 'x', 30)])['complete'], 0)
        with self.assertRaises(ValueError):
            audit.summarize(chain()+[row('GetObject', 'again', 30)])

    def test_rotation_within_session_size(self):
        rows = chain() + chain('other') + chain('large')
        rows[6]['additionalEventData']['bytesTransferredIn'] = 64
        rows[7]['additionalEventData']['bytesTransferredOut'] = 64
        for expected in [2, 0]:
            result = audit.summarize(rows)['controls']
            self.assertEqual(result['rotated_objects'], expected)
            self.assertEqual(result['rotated_actor_matches'], expected)
            self.assertEqual(result['rotated_exact_matches'], 0)
            rows[4]['userIdentity']['accessKeyId'] = 'different'

    def test_multiple_candidates_and_direct_only(self):
        rows = chain() + [row('GetObject', 'direct', 4, via=False),
                          row('DetectLabels', 'different', 2, key='other'),
                          row('GetObject', 'standalone', 1, key='other', via=False)]
        result = audit.summarize(rows)
        self.assertEqual(result['reverse']['object_then_role_and_service'],
                         {'many_to_one': 1, 'one_to_none': 1})
        self.assertEqual(result['controls']['objects_also_read_directly'], 1)
        self.assertEqual(result['controls']['all_direct_roles_differ'], 0)
        self.assertEqual(result['reverse']['object_role']['many'], 1)

    def test_saved_denominators(self):
        saved = json.loads(audit.EXPECTED.read_bytes())
        self.assertEqual(saved['complete'], 564)
        self.assertEqual(sum(saved['timing']['ordering'].values()), saved['complete'])
        self.assertEqual(saved['direct_reads'] + saved['service_reads'], saved['reads'])
        for counts in saved['reverse'].values():
            self.assertEqual(sum(counts.values()), saved['uses'])

    @unittest.skipUnless(os.environ.get('LAB02_CLOUD_TEST'), 'provide pinned local TEST zip')
    def test_external_archive(self):
        actual = audit.report(Path(os.environ['LAB02_CLOUD_TEST']).read_bytes())
        self.assertEqual(actual, json.loads(audit.EXPECTED.read_bytes()))


if __name__ == '__main__':
    unittest.main()
