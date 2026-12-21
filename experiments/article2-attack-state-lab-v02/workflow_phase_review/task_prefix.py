"""Observed processing of a known public prefix, separately from its continuation."""
from .evaluate import natural, require
from .relation import PHASES
from .task_purpose import estimate, IDS, _result, _valid_window

METHODS = ('declaration', 'prefix', 'agreement')


def process(request, reservation, probe, *, first, start, admitted, arrived, asked,
            challenge, available, tick, ttl):
    """first is the authenticated local receipt, never supplied by the observer."""
    base = estimate(request, reservation, None, challenge=challenge, start=start, admitted=admitted,
                    asked=asked, available=available, tick=tick, ttl=ttl)
    declaration = base['methods']['declaration']
    require(isinstance(first, dict) and first.keys() == {*IDS, 'nonce', 'part', 'sha256', 'local_ns', 'seq'}
            and all(first[k] == request[k] for k in IDS)
            and type(first['part']) is int and first['part'] == 1
            and isinstance(first['nonce'], str) and first['nonce'].strip()
            and isinstance(first['sha256'], str) and len(first['sha256']) == 64
            and all(c in '0123456789abcdef' for c in first['sha256']), 'invalid first receipt')
    if not (_valid_window(start, admitted, tick, ttl) and _valid_window(asked, available, tick, ttl)
            and natural(arrived) and admitted <= arrived <= asked):
        observed = _result(None, 'inactive')
    elif probe is None:
        observed = _result(None, 'missing')
    elif not (isinstance(probe, dict)
              and probe.keys() == {*IDS, 'challenge', 'nonce', 'buffer_sha256', 'counted_bytes', 'local_ns', 'seq'}
              and isinstance(challenge, str) and challenge.strip() and probe['challenge'] == challenge
              and all(probe[k] == first[k] for k in (*IDS, 'nonce'))):
        observed = _result(None, 'foreign')
    elif probe['buffer_sha256'] == first['sha256'] and probe['counted_bytes'] is None:
        observed = _result('retain', 'matching_prefix', start + ttl)
    elif (probe['buffer_sha256'] is None and type(probe['counted_bytes']) is int
          and probe['counted_bytes'] == {'file': 64, 'directory': 5}[request['resource']]):
        observed = _result('tally', 'matching_count', start + ttl)
    else:
        observed = _result(None, 'no_unique_effect')
    if None in (observed['use'], declaration['use']):
        agreement = _result(None, 'incomplete')
    elif observed['use'] != declaration['use']:
        agreement = _result(None, 'contradiction')
    else:
        agreement = _result(observed['use'], 'consistent', start + ttl)
    # Forecasting continuation assumes stable processing. This never narrows attack phases.
    return dict(request=dict(request), tick_ns=tick, nonce=first['nonce'],
                methods=dict(declaration=declaration, prefix=observed, agreement=agreement),
                phases=list(PHASES), incident_context='unverified',
                automatic_defender_action_authorized=False)


def permits_continuation(row, now, budget):
    if row['policy'] == 'control':
        return True
    decision, receipt = row['decision'], row['received_ns']
    if (row['policy'] not in METHODS or not all(map(natural, (now, receipt, budget)))
            or decision['request'] != row['request']
            or decision['nonce'] != row['parts'][0]['sink']['nonce']):
        return False
    result = decision['methods'][row['policy']]
    return (result['use'] == 'tally' and decision['tick_ns'] <= receipt < row['start_ns'] + budget
            and receipt <= now < result['valid_until_ns'])
