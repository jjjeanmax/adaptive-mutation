"""Passive two-class temporal replay; no target verdicts read for prediction."""
from hashlib import sha256
import json
from pathlib import Path
import sys

import capture217b as ref
from capture217b import HERE, LAB, check, update
from phase_case_temporal import TemporalHistory

LOCK = HERE / 'sealed251.json'
OLD = json.loads(ref.LOCK.read_bytes())
NAMES = ('local', 'first', 'recent')


def predict(history, data, lag):
    model = TemporalHistory()
    cursor = 0
    for at, key in sorted((card[0], k) for k, card in data.items()):
        while cursor < len(history) and history[cursor][0] + lag*ref.DAY < at:
            end, old, signal, _, positive = history[cursor]
            model.receive(end + lag*ref.DAY, old[0], signal, positive)
            cursor += 1
        yield key, model.observe(at, key[0], data[key][2], complete=True)


def freeze(source, target):
    files = (HERE/'PLAN251.md', Path(__file__), LAB/'phase_case_temporal.py',
             LAB/'phase_case_resolution.py', LAB/'phase_case_context.py',
             HERE/'capture217b.py', ref.LOCK, HERE/'sealed208.json',
             HERE/'outside_outcomes'/'soc65'/'guide.py')
    code = {p.name:sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
            for p in files}
    for name in set(code).intersection(OLD['code']):
        check(OLD['code'][name] == code[name], 'reference source changed')
    check(ref.PINS['test_sha256']==OLD['source'] and ref.PINS['train_sha256']==OLD['target'],
          'unexpected input')
    history, data = ref.populations(source, target)
    pairs, ties, odds = ref.matched(data)
    grouping = sha256()
    for pair in pairs:
        update(grouping, pair)
    check(grouping.hexdigest()==OLD['matching'] and len(pairs)==OLD['pairs']
          and ties==OLD['ties'] and odds==OLD['unpaired'], 'pair mismatch')
    forecasts, stamps = {}, {}
    for lag in ref.DELAYS:
        state, rows = sha256(), {}
        for k, answers in predict(history, data, lag):
            update(state, (k, answers))
            rows[k] = answers
        check(len(rows)==OLD['cases'], 'case coverage')
        forecasts[lag] = rows
        stamps[str(lag)] = state.hexdigest()
        print('Frozen', lag, len(rows), flush=True)
    return dict(code=code, predictions=stamps, matching=grouping.hexdigest(),
                pairs=len(pairs), target=OLD['target'], reference=OLD['source'],
                cases=len(data)), forecasts, pairs


if __name__ == '__main__':
    check(sys.argv[3:] in ([], ['--write']), 'reference target [--write]')
    ref.save(LOCK, freeze(Path(sys.argv[1]), Path(sys.argv[2]))[0], bool(sys.argv[3:]))
