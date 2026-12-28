"""Audit what was registered before each direct HTTP report in the r08b archive.

A shared request key is used for retrospective linkage, not as a feature.
An earlier timestamp on a rotation does not prove receipt by the estimator.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from score138 import clock
from score256 import HERE, a, check, s, verify_or_write

DEST = HERE/'early257.json'
SCORE = HERE/'score256.json'
LOCK = '0a84b6db35ff2aec889bcf89e621c3f2f7688abdc69140496ab2f513bae434f2'


def records(rec):
    """Use only the outer request's own events. Do not follow a downstream key."""
    http = {}
    linked = defaultdict(dict)
    for event in rec['events']:
        key, src = event['request_id'], event['source']
        check(clock(event['occurred_s']) <= clock(event['received_s']))
        if src == 'http':
            check(key not in http)
            http[key] = event
        else:
            check(src in ('auth', 'flow') and src not in linked[key])
            linked[key][src] = event
    for event in rec['public_session_rotations']:
        key = event['request_id']
        check('rotation' not in linked[key])
        linked[key]['rotation'] = event
    for key, sources in linked.items():
        check(key in http and all(e['target_scope_id'] == http[key]['target_scope_id']
                                  for e in sources.values()))
    for key, event in http.items():
        at = clock(event['received_s'])
        if event['target'] == 'peer' or at >= clock(rec['observation_end_s']):
            continue
        aux = linked[key]
        early = {name for name, row in aux.items() if name != 'rotation'
                 and clock(row['received_s']) < at}
        rotation = 'rotation' in aux and clock(aux['rotation']['time_s']) < at
        yield at, dict(n=1, linked=int(bool(aux)), auth_before=int('auth' in early),
                       flow_before=int('flow' in early), received_before=int(bool(early)),
                       rotation_stamp_before=int(rotation),
                       including_rotation_stamp=int(rotation or bool(early)),
                       http_occurred_before=int(clock(event['occurred_s']) < at))


def paired(left, right):
    counts = Counter(n=1)
    for key in ('linked', 'received_before', 'including_rotation_stamp', 'http_occurred_before'):
        x, y = left[key], right[key]
        counts.update({key+'_routine':x, key+'_other':y, key+'_both':x*y,
                       key+'_either':int(bool(x or y))})
    return counts


def measure(root):
    import json
    check(a.c.digest(SCORE) == LOCK)
    expected = json.loads(SCORE.read_bytes())['measures']['r08b/clean/base81']['cells']
    counts = defaultdict(Counter)
    matches = {f'q{q}':Counter(n=0) for q in range(1, 6)}
    runs = 0
    for rec in a.ARCH.m.source(root):
        runs += 1
        data = list(records(rec))
        refs = s.reference(rec)
        pairs, first = s.groups(refs)
        for i, ((at, flags), ref) in enumerate(zip(data, refs, strict=True)):
            check(at == ref[0])
            counts['all'].update(flags)
            counts[f'q{ref[3]}'].update(flags)
            if i in first:
                counts['first'].update(flags)
                counts[f'first_q{ref[3]}'].update(flags)
        for q, left, right, _ in pairs:
            check(refs[left][3] == 0 and refs[right][3] == q)
            check(refs[left][8][:3] == refs[right][8][:3])
            matches[f'q{q}'].update(paired(data[left][1], data[right][1]))
    check(runs == 12 and len(counts) == 14)
    for key, value in counts.items():
        check(value['n'] == expected[key]['n'])
    for key, value in matches.items():
        check(value['n'] == expected.get('pair_'+key, {}).get('n', 0))
    check(sum(v['n'] for v in matches.values()) == expected['pairs']['n'])
    return dict(cells=counts, pairs=matches, runs=runs, script=a.c.digest(Path(__file__)),
                source=LOCK, archive=a.ARCH.m.PUBLIC_SHA, delivery=None, corporate=None,
                boundary='strictly before direct HTTP received_s, equal stamps excluded',
                received_before='same request auth or flow received_s, rotation time excluded',
                first='first non-boundary agent request per non-initial phase interval',
                pairs_by='same interval, service, object and method, grouped by nonroutine phase')


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, measure(Path(sys.argv[1])), len(sys.argv)==3))
