import json
import unittest

from workflow_phase_link_public.agent_task_context.audit import HERE, analyze


class PublicTaskLinkTest(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((HERE / 'result.json').read_bytes())['evidence']

    def test_owner_comment_precedes_the_linked_task(self):
        result = analyze(self.data)
        self.assertEqual(result['joined_owner_comment_preceding_session_and_run'], 1)
        self.assertIsNone(result['phase_accuracy'])

    def test_owner_comment_in_same_second_as_session_is_ambiguous(self):
        instruction = self.data['owner_instruction']
        instruction['created_at'] = instruction['updated_at'] = '2026-03-17T05:13:12Z'
        self.assertEqual(analyze(self.data)['joined_owner_comment_preceding_session_and_run'], 0)

    def test_comment_on_another_task_is_not_evidence(self):
        self.data['owner_instruction']['id'] += 1
        self.assertEqual(analyze(self.data)['joined_owner_comment_preceding_session_and_run'], 0)
