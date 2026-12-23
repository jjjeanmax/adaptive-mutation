"""Passive replay of 9f16876 for messages 36 and 37. Python -I -S -B.

Uses only pinned local Git objects and copies in memory. The C3 prefix is
a journal-order control, not a contemporaneous receipt or a run outcome.
"""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from types import ModuleType, SimpleNamespace

REV = '9f168766689e5d7446b7d980b5d9babb8f81ad50'
READER = '14cd12037f695e5ab583eb493b529135f55793a1a757a677776bf51be44b1f63'
SCORER = '58ad159b4709bb66d2d30c4edca39e97d3d873c7ab927a68db2140fd3f7136b8'
REPORTS = '45b790bc8a811e10e7864f4e42520a70c3bd35cfbb9e115dab197a3913fee0ce'
FRESH = '0bd97ba1c788c51a2f25fd7e2a8aff338c140e3f05cd76ea9aa2614cdd112053'


def controls():
    path = Path(__file__).with_name('verify_claude_v36.py')
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    if sha256(raw).hexdigest() != READER:
        raise ValueError('v36 reader')
    ref = ModuleType('v36')
    ref.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), vars(ref))
    ref.NEW, ref.FRESH = REV, FRESH
    helpers, base = ref.helpers()
    helpers.SCORERS[REV], helpers.REPORTS[REV] = SCORER, REPORTS
    files = base.snapshot(REV, None)
    evaluate = helpers.scorer(SimpleNamespace(ROOT=base.ROOT, PREFIX=base.PREFIX,
                                              COMMON=ref.COMMON), files, REV)
    pairs = []

    def archived(logs):
        result = evaluate(deepcopy(logs))
        archive = result['service_confirmation']['archive_rule']
        ref.require(result['integrity']['accepted'] == archive['integrity_accepted'], 'integrity')
        ref.require(all(p['pair_outcome'] == p['pair_outcome_archive_rule']
                        for p in result['pairs']), 'original outcome')
        pairs.append(len(result['pairs']))
        return result

    wire = helpers.originals(base, REV, files, archived)
    logs, expected = ref.fresh(base)
    ref.require(all(expected[k] == value for k, value in archived(logs).items()), '3.2 saved report')
    ref.require(base.confirmed(logs) == (503, 503) and len(pairs) == 9 and sum(pairs) == 52,
                'originals')
    print(REV[:7], '3.2 local 503/503, same admission on 9/9 archives and outcomes on 52/52 pairs')
    return ref, helpers, base, evaluate, wire, logs, expected['pairs']


def journal(logs, role):
    rows, = [v for k, v in logs.items() if k.startswith(role+'-')]
    return rows


def first_request(logs, block):
    return next(r['request_id'] for r in journal(logs, 'meter') if r['event'] == 'request'
                and r['block'] == block and r['status'] == 'ok')


def repeat(logs, location, original):
    changed = deepcopy(logs)
    service = journal(changed, 'service')
    at = first_request(logs, location)
    i, = [i for i, r in enumerate(service) if r.get('request_id') == at]
    service.insert(i+1, dict(service[i], request_id=first_request(logs, original)))
    for i, r in enumerate(service, 1):
        r['seq'] = i
    return changed


def prefix(logs, c3):
    """Keep local order only. No subtraction across instruments.

    The test controls have consecutive blocks. Stop each journal at its
    own boundary. The first service answer outside this meter prefix is
    a delimiter, never evidence for a successful response.
    """
    coord = logs['coordinator.jsonl']
    meter = journal(logs, 'meter')
    service = journal(logs, 'service')
    end = next(i for i, row in enumerate(coord)
               if row['event'] == 'block_end' and row['block'] == c3)
    close = next(i for i, row in enumerate(meter)
                 if row['event'] == 'block_close' and row['block'] == c3)
    ids = {r['request_id'] for r in meter[:close+1] if r.get('request_id')}
    boundary = next(i for i, row in enumerate(service)
                    if row['event'] == 'answer' and row['request_id'] not in ids)
    return {'coordinator.jsonl': coord[:end+1], 'meter-cut': meter[:close+1],
            'service-cut': service[:boundary]}


def replay():
    ref, helpers, base, evaluate, wire, logs, pairs = controls()
    c3, c4 = [next(p['block'] for p in pairs if p['control'] == name) for name in ('C3', 'C4')]
    original_cut = prefix(logs, c3)
    ok, unknown = 'success', 'unknown'

    def check(name, data, count, archive, outcome, old, block_hits, *, block='C3',
              issue=None, old_issue=None, prefix_hits=None, localised=0, missing_blocks=0):
        result = evaluate(deepcopy(data))
        pair, = [p for p in result['pairs'] if p['control'] == block]
        tasks = [t for t in result['tasks'] if t['control'] == block]
        ref.require(len(tasks) == 2 and sum(t['break_localised'] is True for t in tasks)
                    == localised, name+' evidence of liveness')
        s = result['service_confirmation']
        entire = s['archive_rule']
        ref.require((pair['pair_outcome'], pair['pair_outcome_archive_rule']) == (outcome, old), name)
        ref.require(sum(ref.before_block(data, p)[0] for p in result['pairs']) ==
                    s['ok_requests_confirmed_once'] == count, name+' matches')
        ref.require(base.confirmed(data)[0] == entire['ok_requests_confirmed_once'] == archive,
                    name+' archive matches')
        ref.require({r['kind'] for r in result['integrity']['failures']} ==
                    ({issue} if issue else set()) and result['integrity']['accepted'] == (not issue),
                    name+' integrity')
        ref.require(entire['failure_kinds'] == ([old_issue] if old_issue else []) and
                    entire['integrity_accepted'] == (not old_issue), name+' archive integrity')
        ref.require(len(s['blocks_with_a_missing_journal_of_a_service_registered_before_start'])
                    == missing_blocks, name+' missing blocks')
        total = {'W1': 68, 'C3': 72, 'C4': 71}[block]
        ref.require(ref.before_block(data, pair) == (block_hits, total), name+' block matches')
        if prefix_hits is not None:
            cut = prefix(data, c3)
            ref.require(block == 'C3' and (cut == original_cut) == (prefix_hits == 72)
                        and ref.before_block(cut, pair) == (prefix_hits, 72), name+' C3 prefix')
        print(block, name, 'block/archive outcomes', outcome, old, 'matches across blocks', count,
              'archive matches', archive, 'retrospective block matches', block_hits,
              'C3 prefix matches', prefix_hits, 'integrity issues', issue, old_issue)

    check('original', wire, 68, 68, ok, ok, 68, block='W1')
    check('old hello', helpers.shifted(wire, 'delayed_hello'), 68, 68, unknown, unknown, 68, block='W1')
    check('late registration', helpers.shifted(wire, 'late_registration'), 0, 68,
          unknown, ok, 0, block='W1', issue='service_answer')
    check('original', logs, 503, 503, ok, ok, 72, prefix_hits=72)
    def scenario(k):
        return ref.test_case(logs, k)

    check('new probe', scenario('valid_probe'), 503, 503, ok, ok, 72, localised=2)
    check('old hello', scenario('delayed_hello'), 503, 503, unknown, unknown, 72)
    check('old reply', scenario('old_reply'), 503, 503, unknown, unknown, 71, block='C4',
          issue='liveness', old_issue='liveness')
    for key, count in (('after_C3', 287), ('late_registration', 0)):
        check(key, scenario(key), count, 503, unknown, ok, 0, issue='service_answer')
    late = scenario('missing_late_service')
    lost = 'service_journal_missing'
    check('new source after C7 without journal', late, 503, 503, ok, unknown, 72,
          old_issue=lost, prefix_hits=72)
    present = deepcopy(late)
    extra = 'service-abcdef012345'
    present[extra+'.jsonl'] = [dict(r, clock_id=extra) for r in journal(late, 'service')]
    check('new source after C7 with journal', present, 503, 0, ok, unknown, 72,
          old_issue='service_answer')

    # No C3 input changes. The extra source without a journal can only
    # become relevant to C4-C7, but global integrity still affects C3.
    between = deepcopy(late)
    coord = between['coordinator.jsonl']
    added = coord.pop(-2)
    ref.require(added['node_clock_id'] == extra, 'new registration')
    i = len(original_cut['coordinator.jsonl'])
    coord.insert(i, dict(added, **{k: coord[i-1][k] for k in ('perf_ns', 'mono_ns', 'wall_utc_ns')}))
    for seq, row in enumerate(coord, 1):
        row['seq'] = seq
    check('new source after C3 without journal', between, 503, 503, unknown, unknown, 72,
          issue=lost, old_issue=lost, missing_blocks=4, prefix_hits=72)
    for name, location, origin, before, across in (
            ('C3 duplicate', c3, c3, 71, 71),
            ('C4 duplicate', c4, c4, 72, 72),
            ('C3 ID reused in C4', c4, c3, 72, 71)):
        check(name, repeat(logs, location, origin), 502, 502, unknown, unknown, across,
              issue='service_answer', old_issue='service_answer', prefix_hits=before)


if __name__ == '__main__':
    replay()
