"""Count recorded outcomes only. Do not extrapolate the unobserved fifth step."""
from collections import Counter, defaultdict
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parent / 'closed_loop'


def require(ok):
    if not ok:
        raise ValueError('inconsistent observation window')


def rows(folder, name, kind, value):
    out = defaultdict(list)
    with (folder / (name + '.jsonl')).open(encoding='utf-8') as stream:
        for line in stream:
            item = json.loads(line)
            if item.get('kind') == kind:
                ident = item['identity']
                key = (ident['session'], ident['task'], ident['operation'])
                out[key].append(value(item['answer']))
    return out


def recount(folder):
    service = rows(folder, 'service', 'step',
                   lambda a: (a['row']['slot'], a['row']['task']['status']))
    recorder = rows(folder, 'recorder', 'receipt',
                    lambda a: (a['slot'], a['count'], a['complete']))
    require(len(service) == 1600 and service.keys() == recorder.keys())
    counts = Counter()
    for key, steps in service.items():
        seen = recorder[key]
        for stream in (steps, seen):
            require([r[0] for r in stream] == [1, 2, 3, 4])
        if seen[-1][2] is True:
            require(seen[-1][1] == 3)
            counts['complete'] += 1
        else:
            require([s[1] for s in steps] == [410, 'renewed', 200, 200])
            require([s[1] for s in seen] == [0, 0, 1, 2] and all(s[2] is False for s in seen))
            counts['two_of_three'] += 1
    return counts


if __name__ == '__main__':
    for series in ('ledger48', 'disagreement48', 'approval49'):
        print(series, dict(recount(ROOT / series / 'observed')))
