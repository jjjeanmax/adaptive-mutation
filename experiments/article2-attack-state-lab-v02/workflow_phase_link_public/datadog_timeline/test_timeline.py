"""Offline checks. A timestamp match never supplies a task label or a receipt."""
import json
import unittest

from . import timeline as t


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((t.HERE / 'snapshot.json').read_bytes())

    def test_exact_frozen_projection(self):
        result = t.analyze(self.data)
        self.assertEqual(dict(result, snapshot_sha256=t.sha256(t.stable(self.data)).hexdigest()),
                         json.loads((t.HERE / 'result.json').read_bytes()))
        self.assertEqual([o['reported_step_minus_earliest_created_seconds'] for o in result['objects']],
                         [11, 15, 25, -49])
        self.assertEqual([o['unique_opening_clock_match'] for o in result['objects']],
                         [False, True, None, None])
        self.assertEqual((result['linked_keys'], result['positive_nominal_leads']), (4, 3))
        self.assertEqual((result['task_phase_labels'], result['delivery_receipts']), (0, 0))
        self.assertIsNone(result['timely_phase_accuracy'])
        self.assertIsNone(result['phase_accuracy'])

    def test_project_and_type_are_part_of_identity(self):
        for other in (dict(event_type='IssuesEvent'), dict(project='P2')):
            events = [dict(e, **other) if e['number'] == 7 else e for e in self.data['events']]
            result = t.analyze(dict(self.data, events=events))
            self.assertEqual(result['linked_keys'], 3)
            self.assertIsNone(result['objects'][0]['reported_step_minus_earliest_created_seconds'])

    def test_no_unique_opening_from_duplicate_or_different_action(self):
        row = next(e for e in self.data['events'] if e['number'] == 8)
        self.data['events'].append(dict(row))
        self.assertEqual(t.analyze(self.data)['exact_opening_matches'], 0)

    def test_revision_and_clock_have_different_meanings(self):
        result = t.analyze(self.data)['revision']
        self.assertTrue(result['same_sha'] and result['committer_matches_reported_second'])
        self.assertEqual(result['same_head_as_case'], 0)
        self.data['git_revision']['sha'] = '0' * 40
        result = t.analyze(self.data)['revision']
        self.assertFalse(result['same_sha'])
        self.assertIsNone(result['committer_matches_reported_second'])

    def test_review_must_precede_merge_and_refer_to_correct_head(self):
        control, other = self.data['controls']
        first, second = t.analyze(self.data)['fix_controls']
        self.assertEqual(first['merge_minus_report_seconds'], 49)
        self.assertIsNone(second['merge_minus_report_seconds'])
        self.assertEqual([first['merge_minus_approval_seconds'], second['merge_minus_approval_seconds']],
                         [[2802], [3055]])
        self.assertEqual(second['matched_merge_flags'], [0])
        control['approvals'][0]['submitted_at'] = control['merged_at']
        other['approvals'][0]['commit_id'] = control['head_sha']
        self.assertEqual([c['premerge_head_approvals'] for c in t.analyze(self.data)['fix_controls']], [0, 0])

    def test_api_unavailability_does_not_remove_archive_events(self):
        self.assertEqual([x['status'] for x in self.data['cards']], [404] * 4)
        self.assertEqual(t.analyze(self.data)['linked_keys'], 4)
