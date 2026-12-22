import json
import unittest

from workflow_phase_link_public.agent_task_context.audit import HERE, analyze, verify_projection


class PublicTaskLinkTest(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((HERE / 'result.json').read_bytes())['evidence']
        self.run, = self.data['workflow_runs']
        self.session, = [s for s in self.data['agent_sessions'] if s['id'] == self.run['session_id']]
        self.task, = [t for t in self.data['agent_tasks'] if t['id'] == self.session['task_id']]

    def test_owner_comment_precedes_the_linked_task(self):
        verify_projection(self.data)
        result = analyze(self.data)
        self.assertEqual(result['joined_owner_comment_preceding_session_and_run'], 1)
        self.assertEqual(result['owner_instruction_task_session_run_chains'], 1)
        self.assertIsNone(result['phase_accuracy'])

    def test_equal_ids_cannot_silently_overwrite_conflicting_runs(self):
        self.data['workflow_runs'].insert(0, dict(self.run, session_id='other'))
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            analyze(self.data)

    def test_session_must_have_one_parent(self):
        self.data['agent_tasks'][0]['sessions'].append(dict(id=self.session['id'], session_index=1))
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            analyze(self.data)

    def test_repeated_index_inside_task_is_invalid(self):
        self.task['sessions'].append(dict(id='other', session_index=self.session['session_index']))
        with self.assertRaisesRegex(ValueError, 'session index'):
            analyze(self.data)

    def test_a_second_run_cannot_claim_the_same_session(self):
        self.data['workflow_runs'].append(dict(self.run, id=self.run['id']+1))
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            analyze(self.data)

    def test_session_cannot_claim_another_sessions_run(self):
        other = next(s for s in self.data['agent_sessions'] if s['run_id'] is None)
        other['run_id'] = self.run['id']
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            analyze(self.data)

    def test_projection_detects_a_jointly_corrupted_reference(self):
        self.run['id'] += 1
        self.session['run_id'] = self.run['id']
        self.assertEqual(analyze(self.data)['owner_instruction_task_session_run_chains'], 1)
        with self.assertRaisesRegex(ValueError, 'projection changed'):
            verify_projection(self.data)

    def test_old_chronology_alone_does_not_confirm_the_whole_chain(self):
        for row, name, value in (
                (self.task, 'created_at', '2026-03-17T05:13:04Z'),
                (self.task, 'created_at', '2026-03-17T05:13:12.244000Z'),
                (self.run, 'run_started_at', '2026-03-17T05:13:12Z'),
                (self.session, 'completed_at', None),
                (self.session, 'completed_at', '2026-03-17T05:13:13Z'),
                (self.session, 'completed_at', '2026-03-17T05:13:13.999999Z')):
            with self.subTest(field=name, value=value):
                old = row[name]
                row[name] = value
                result = analyze(self.data)
                self.assertEqual(result['joined_owner_comment_preceding_session_and_run'], 1)
                self.assertEqual(result['owner_instruction_task_session_run_chains'], 0)
                row[name] = old

    def test_half_open_second_fits_session_exactly(self):
        self.session['completed_at'] = '2026-03-17T05:13:14Z'
        self.assertEqual(analyze(self.data)['owner_instruction_task_session_run_chains'], 1)

    def test_incomplete_reverse_reference_is_not_a_chain(self):
        self.run['session_id'] = 'other'
        result = analyze(self.data)
        self.assertEqual(result['mutual_task_session_links'], 4)
        self.assertEqual(result['owner_instruction_task_session_run_chains'], 0)

    def test_timezone_is_required(self):
        self.session['completed_at'] = self.session['completed_at'][:-1]
        with self.assertRaisesRegex(ValueError, 'UTC'):
            analyze(self.data)

    def test_owner_comment_in_same_second_as_session_is_ambiguous(self):
        instruction = self.data['owner_instruction']
        instruction['created_at'] = instruction['updated_at'] = '2026-03-17T05:13:12Z'
        self.assertEqual(analyze(self.data)['joined_owner_comment_preceding_session_and_run'], 0)

    def test_comment_on_another_task_is_not_evidence(self):
        self.data['owner_instruction']['id'] += 1
        self.assertEqual(analyze(self.data)['joined_owner_comment_preceding_session_and_run'], 0)
