"""Replay only after the fixed local numerical tape has been sealed."""
from collections import Counter
import json
from pathlib import Path
import sys

from live243c import HERE, TAPE, GAP, PLAN_SHA, archive, digest, jobs, require

LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_request_handler_history import CATALOG, COUNT, DESCRIBE, READ_REMOTE, handler
from phase_request_resume_shift import shift_masks

DEST = HERE / 'score243c.json'
MODES = ('actual', 'missing_status', 'unknown')
RULES = ('reset', 'strict', 'tolerant', 'diverse')


def verify(job, row):
    n, prior, next_kind, other, repeat = job
    calls, total = row
    base = 10 + repeat
    require(len(calls) == n + 1)
    require(total == n*base + n*(n-1)*(2*n-1)//6 +
            (32 if next_kind == 'info' else base + n*n))
    for j, (s, path, start, end, value) in enumerate(calls):
        require(0 < start <= end and (not j or calls[j-1][3] <= start))
        require(s == (other if j == n else 0))
        if j == n and next_kind == 'info':
            require(path == '/info' and value == 32 and handler('GET', path) == DESCRIBE)
        else:
            relay = j < n and (prior == 'relay' or prior == 'mixed' and j % 2)
            require(path == ('/relay/' if relay else '/items/') + str(j))
            require(value == base + j*j)
            require(handler('GET', path) == (READ_REMOTE if relay else CATALOG))
        if 0 < j < n:
            require(start - calls[j-1][2] <= GAP)
    idle = calls[-1][2] - calls[-2][3]
    require(idle > GAP)
    return idle


def replay(calls, mode):
    history = []
    for j, (service, path, *_rest) in enumerate(calls[:-1]):
        mark = 0 if mode == 'missing_status' and j == len(calls)-3 else 1
        kind = 0 if mode == 'unknown' else handler('GET', path)
        history.append((0, mark, service*COUNT+kind))
    current, path = calls[-1][:2]
    kind = 0 if mode == 'unknown' else handler('GET', path)
    return (63, *shift_masks(tuple(history), 'GET', current, kind))


def describe(counts):
    return dict(n=sum(counts.values()), right=counts[1], false_q1=counts[2],
                other_wrong=sum(c for m,c in counts.items() if m in (4,8,16,32)),
                excluded=sum(c for m,c in counts.items() if not m & 1),
                ambiguous=sum(c for m,c in counts.items() if m.bit_count()>1))


def score(pin):
    require(digest(TAPE) == pin)
    data = json.loads(TAPE.read_bytes())
    require(data['plan'] == PLAN_SHA and data['script'] == digest(HERE/'live243c.py'))
    old = archive()
    rows = list(zip(jobs(), data['records'], strict=True))
    idle = [verify(job, row) for job, row in rows]
    require(len(idle) == 192)
    results = {}
    for mode in MODES:
        counts = {}
        blocks = {}
        for job, (calls, _total) in rows:
            masks = replay(calls, mode)
            require(len(masks) == 4 and all(type(m) is int and 1 <= m <= 63 for m in masks))
            n, past, end, swap, _repeat = job
            group = f'{n}/{past}/{end}/{swap}'
            require(blocks.setdefault(group, masks) == masks)
            for key in ('all', str(n), past, end, f'change_{swap}', past+'_'+end):
                bucket = counts.setdefault(key, {rule: Counter() for rule in RULES})
                for rule, mask in zip(RULES, masks, strict=True):
                    bucket[rule][mask] += 1
        require(len(blocks) == 48)
        results[mode] = dict(groups=blocks, strata={
            key: {rule: describe(b) for rule,b in table.items()}
            for key,table in counts.items()})
    files = [Path(__file__), LAB/'phase_request_resume_shift.py',
             LAB/'phase_request_handler_history.py', LAB/'phase_request_two_lines.py']
    return dict(plan=PLAN_SHA, tape=pin, capture=data['script'],
                pins={f.name:digest(f) for f in files}, archives=old,
                idle_min_ns=min(idle), idle_max_ns=max(idle), count=len(idle),
                timely=None, results=results)


if __name__ == '__main__':
    result = score(sys.argv[1])
    if sys.argv[2:] == ['--write']:
        with DEST.open('x', encoding='utf-8', newline='\n') as stream:
            json.dump(result, stream, sort_keys=True, indent=2)
            stream.write('\n')
    else:
        require(not sys.argv[2:] and json.loads(DEST.read_bytes()) == json.loads(json.dumps(result)))
    print(result['idle_min_ns'], result['idle_max_ns'])
    for mode in MODES:
        print(mode, result['results'][mode]['strata']['all'])
