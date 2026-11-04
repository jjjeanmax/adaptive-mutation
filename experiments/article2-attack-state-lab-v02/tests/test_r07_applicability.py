import unittest
import numpy as np
from enterprise_applicability import assess_applicability, attach_transitions


class EnterpriseApplicabilityTests(unittest.TestCase):
    def record(self):
        return {'events': [{'source': 'flow', 'occurred_s': 0., 'received_s': .01}],
                'correlation': {'basis': 'verified_principal', 'identity_verified': True, 'ambiguous': False}}

    def test_ip_and_whitelist_alone_cannot_satisfy_identity_contract(self):
        record = self.record()
        record['correlation'] = {'basis': 'network_only', 'identity_verified': False, 'ambiguous': True}
        record['events'][0]['source_context'] = {'allowlisted': True}
        result = assess_applicability(record, 1, {})
        self.assertFalse(result['applicable'])
        self.assertIn('identity_correlation_unverified_or_ambiguous', result['reasons'])

    def test_flow_alone_cannot_confirm_endpoint_dependent_state(self):
        profile = {'state_source_requirements': {'q4': [['endpoint', 'auth', 'application']]}}
        self.assertFalse(assess_applicability(self.record(), 4, profile)['applicable'])
        self.assertTrue(assess_applicability(self.record(), 1, profile)['applicable'])

    def test_stale_and_rejected_observations_are_explicit(self):
        record = self.record()
        record['events'][0]['received_s'] = 31.
        record['normalization_counts'] = {'input': 10, 'rejected': {'invalid_time': 2}}
        result = assess_applicability(record, 1, {})
        self.assertIn('stale_observations', result['reasons'])
        self.assertIn('excessive_rejected_telemetry', result['reasons'])

    def test_transition_does_not_bridge_abstention_or_missing_window(self):
        rows = [{'family_id': 'a', 'window_index': i, 'predicted_state': q,
                 'uncertainty': {'confidence': .9}} for i, q in [(0, 1), (1, 2), (2, None), (3, 3), (5, 4)]]
        attach_transitions(rows, np.eye(6))
        self.assertEqual(rows[1]['state_transition']['status'], 'changed')
        self.assertEqual(rows[3]['state_transition']['status'], 'unavailable')
        self.assertEqual(rows[4]['state_transition']['status'], 'unobserved_interval')


if __name__ == '__main__':
    unittest.main()
