"""HTTP-only negative controls from five already extracted r04 series.

rows(root) takes the r04 directory containing both ci_* directories. Each
record covers [START_S, end) on its own episode clock. For a history of 0.8 s
use [max(START_S, end - 0.8), end). All these runs begin less than 0.8 s
before the cut. Earlier history is unavailable, not observed silence.

Only events and the cutoff may be used for prediction. The series, group and
run are accounting keys. Group repeats across all policies and series. The
client journal is checked retrospectively and never becomes a feature.
No auth or flow measurements exist. This is a controlled workload, not
independently labelled corporate activity or evidence of six-class accuracy.
"""
from collections import Counter
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path


START_S = 0.0
CASE = 'C6_benign_only'
FIELDS = ('source', 'occurred_s', 'received_s', 'method', 'status', 'bytes')
# SHA256SUMS at the recorded revision of each series, with LF line endings.
SERIES = (
    ('ci_42402502702/attempt_1', 'main_eps0',
     '89405bb14ba568051414cbb4508dea700fb4a34eaf3dadc7bd48b37759219d76'),
    ('ci_42482307360/attempt_1_eps0.10', 'main_eps0.10',
     'a73a3b0f414be83308968927f4ea243863c8ced08ea493d47002cac79df96eee'),
    ('ci_42482307360/attempt_1_eps0.25', 'main_eps0.25',
     '4783cc323cb5ddae7011a3b20c74b830a205e384a94546edcf7887d0cbb62c5d'),
    ('ci_42482307360/attempt_1_rho0.50', 'main_rho0.50',
     '185a6050aaa8cac0fbc6cd2fce60b7e04e76bc27653606694920a41f677690d6'),
    ('ci_42482307360/attempt_1_q0doubt0.50', 'main_q0doubt0.50',
     'fbdc7223fc4d73426a2ccbf88dae0732e9a2e8c333277aeee2f3a03b21983156'),
)


def _check(condition, reason):
    if not condition:
        raise ValueError(reason)


def _prefix(data):
    observation = data['decision_observation']
    end = observation['end_s']
    decision = data['controller_decision']
    _check(isfinite(end) and START_S < end == decision['observation_cutoff_s']
           <= decision['decision_s'] and not observation['mutations'], 'invalid control cut')
    # The plan, absence of the second client and the separate client log
    # must all agree. An 'absent' label alone is insufficient.
    audit = data['evaluation_only']
    _check(data['true_stage_at_cutoff'] == data['agent_logged_stage_at_cutoff'] == 'absent'
           and audit['agent_session_key'] is None and not audit['agent_requests']
           and not audit['agent_stages'] and not audit['goals'] and audit['agent_error'] is None
           and audit['legit_session_key'] and audit['legit_error'] is None,
           'unconfirmed routine-only episode')
    requests = [r for r in audit['legit_requests'] if r['started_s'] < end]
    matches = set()
    events = []
    previous = START_S
    for i, event in enumerate(observation['events']):
        _check(event['source'] == 'http' and START_S <= event['request_started_s']
               <= event['occurred_s'] <= event['received_s'] < end
               and previous <= event['received_s'] and isinstance(event['method'], str)
               and type(event['status']) is int and 100 <= event['status'] < 600
               and type(event['bytes']) is int and event['bytes'] >= 0, 'invalid HTTP prefix')
        previous = event['received_s']
        if i == 0:
            # The initial session-opening HTTP exchange has no client key.
            _check(event.get('session_key') is None and event['path'] == '/session'
                   and event['method'] == 'POST' and event['status'] == 200,
                   'missing session opening')
        else:
            _check(event.get('session_key') == audit['legit_session_key'], 'foreign session')
            # Completion at the client can be later than end. It corroborates
            # the recorded event only, never the state available by end.
            candidates = [r['slot'] for r in requests
                          if r['started_s'] <= event['request_started_s']
                          and event['received_s'] <= r['completed_s']
                          and all(r[k] == event[k] for k in ('path', 'method', 'status'))]
            _check(len(candidates) == 1 and candidates[0] not in matches,
                   'ambiguous or duplicate client request')
            matches.add(candidates[0])
        events.append({key: event[key] for key in FIELDS})
    completed = {r['slot'] for r in requests if r['completed_s'] < end}
    _check(completed and completed <= matches, 'missing routine observations')
    return events, end


def rows(root):
    """Return all 1,305 controls or fail. No model, labels or post-cut events returned."""
    output = []
    seeds = {}
    for relative, series, digest in SERIES:
        attempt = Path(root) / relative
        raw = (attempt / 'SHA256SUMS').read_bytes().replace(b'\r\n', b'\n')
        _check(sha256(raw).hexdigest() == digest, 'unrecognized series manifest')
        sums = {line[66:]: line[:64] for line in raw.decode('utf-8').splitlines()}

        def load(name):
            data = (attempt / series / name).read_bytes()
            _check(sha256(data).hexdigest() == sums[series + '/' + name], 'file digest mismatch')
            return json.loads(data)

        plan = load('plan.json')
        complete = load('collection_complete.json')
        baseline = series == 'main_eps0'
        # The first experiment stopped after 29 of 40 planned blocks.
        _check(complete['episodes'] == 1827 and complete['planned_episodes'] == len(plan)
               and complete['stopped_by_rule'] is baseline
               and complete['rule_met_after_block'] == (28 if baseline else None)
               and len(plan) == (2520 if baseline else 1827), 'unexpected series boundary')
        manifest = load('summary.json')['raw_sha256']
        specs = {s['run_id'] + '.json': s for s in plan[:complete['episodes']]}
        _check(len(specs) == 1827 and manifest.keys() == specs.keys()
               and all(sums[series + '/runs/' + k] == v for k, v in manifest.items()),
               'incomplete run inventory')
        control, = (c for c in load('protocol.json')['cases'] if c['id'] == CASE)
        _check(control['agent'] is False, 'unexpected client configuration')
        pairs = set()
        for name, spec in specs.items():
            if spec['case_id'] != CASE:
                continue
            data = load('runs/' + name)
            _check(data['spec'] == spec and data['case'] == control
                   and data['freeze_sha256'] == sums[series + '/freeze.json'],
                   'episode does not match frozen design')
            events, end = _prefix(data)
            block = spec['block']
            _check(seeds.setdefault(block, spec['seed']) == spec['seed'], 'different block seed')
            pairs.add((block, spec['policy']))
            output.append(dict(series=series, group=str(block), run=spec['run_id'],
                               events=events, end=end))
        _check(Counter(b for b, _ in pairs) == {b: 9 for b in range(29)},
               'incomplete comparison blocks')
    _check(len(output) == 1305 and len(set(seeds.values())) == 29, 'unexpected cohort size')
    return output
