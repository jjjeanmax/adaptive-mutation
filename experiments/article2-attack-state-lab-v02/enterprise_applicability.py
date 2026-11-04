"""Evidence applicability for an explicitly configured corporate deployment.

These are configurable evidence requirements, not learned attack labels. A
rejected observation is unknown; it is never relabeled as benign.
"""
import math
from q2_support import assess_q2_support


def assess_applicability(record, candidate_state, profile, *, q2_evidence=None, q2_calibration=None, decision_time_s=None):
    """Apply freshness at an explicit run-relative decision time when supplied.

    max_observation_age_s bounds age independently of delivery lag. For existing
    profiles without that field it defaults to max_delivery_lag_s (30 seconds
    when neither is configured). No decision time preserves the legacy path.
    """
    reasons = []
    q2_support = assess_q2_support(record, candidate_state, profile,
                                   evidence=q2_evidence, calibration=q2_calibration, decision_time_s=decision_time_s)
    correlation = record.get('correlation', {})
    # Entity correlation is independent of Source Trust authentication. Retain
    # old profiles/windows, but an explicit new value takes precedence.
    if profile.get('require_verified_entity', profile.get('require_verified_identity', True)):
        verified = correlation.get('entity_verified', correlation.get('identity_verified'))
        if verified is not True or correlation.get('ambiguous') is not False:
            reasons.append('identity_correlation_unverified_or_ambiguous')
    counts = record.get('normalization_counts', {})
    total = counts.get('input', 0)
    rejected = sum(counts.get('rejected', {}).values())
    if total and rejected / total > profile.get('max_rejected_event_fraction', 0.05):
        reasons.append('excessive_rejected_telemetry')
    events = record.get('events', [])
    sources = {e.get('source') for e in events}
    if not events:
        reasons.append('no_observations')
    max_lag = float(profile.get('max_delivery_lag_s', 30.0))
    if not math.isfinite(max_lag) or max_lag < 0:
        raise ValueError('max_delivery_lag_s must be finite and nonnegative')
    if any(not math.isfinite(float(e['received_s']) - float(e['occurred_s'])) or
           float(e['received_s']) - float(e['occurred_s']) > max_lag for e in events):
        reasons.append('stale_observations')
    if decision_time_s is not None:
        if (type(decision_time_s) not in (int, float) or not math.isfinite(decision_time_s) or decision_time_s < 0
                or record.get('clock_domain') != 'run_relative'):
            raise ValueError('decision time requires the same explicit clock domain and a finite nonnegative value')
        if any(decision_time_s < float(event['received_s']) for event in events):
            raise ValueError('decision time cannot precede an observed receipt')
        max_age = profile.get('max_observation_age_s', max_lag)
        if type(max_age) not in (int, float) or not math.isfinite(max_age) or max_age < 0:
            raise ValueError('max_observation_age_s must be finite and nonnegative')
        if any(decision_time_s-float(event['occurred_s']) > max_age for event in events):
            reasons.append('stale_observations_at_decision_time')
    requirements = profile.get('state_source_requirements', {}).get(f'q{candidate_state}', [])
    for alternatives in requirements:
        if not sources.intersection(alternatives):
            reasons.append('missing_state_evidence:' + '|'.join(sorted(alternatives)))
    if q2_support is not None:
        reasons.extend(q2_support['reasons'])
    result = {'applicable': not reasons, 'reasons': reasons,
            'profile_id': profile.get('profile_id', 'custom'),
            'identity_basis': correlation.get('basis', 'unknown'),
            'observed_sources': sorted(sources),
            'interpretation': 'deployment evidence contract; not a guarantee of real-world accuracy'}
    if q2_support is not None:
        result['q2_support'] = q2_support
    return result


def attach_transitions(results, transition_matrix):
    """Expose only observed adjacent accepted-state changes to downstream Lab03."""
    previous = {}
    for result in sorted(results, key=lambda r: (r['family_id'], r['window_index'])):
        family = result['family_id']
        last = previous.get(family)
        state = result['predicted_state']
        transition = {'status': 'unavailable', 'from_state': None, 'to_state': state}
        if state is not None and last and last['predicted_state'] is not None:
            if result['window_index'] == last['window_index'] + 1:
                before = last['predicted_state']
                transition = {
                    'status': 'changed' if before != state else 'unchanged',
                    'from_state': before, 'to_state': state,
                    'from_confidence': last['uncertainty']['confidence'],
                    'to_confidence': result['uncertainty']['confidence'],
                    'prior_transition_weight': float(transition_matrix[before][state]),
                    'interpretation': 'change of accepted state labels, not confirmed compromise progression'}
            else:
                transition['status'] = 'unobserved_interval'
        result['state_transition'] = transition
        previous[family] = result
    return results
