"""Count flow-only histories on the exact frozen density development rows.

Run beside this file with python -B support155.py ARCHIVE_DIRECTORY [--write].
The original collector is observed in process, without fitting or changing it.
"""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

for key in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'):
    os.environ[key] = '1'

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_replay import density_fit as d
from phase_density import DensityStream
from phase_observations import SYMBOLS
from archive_transition_diagnostic_r08b import ARCHIVES

PIN = '65a564508ee260bff32075dae901c79e583380794afbd50985ddbaa9e3865e0c'
PARTS = ('train', 'tune')
FIELDS = ('cuts', 'rows', 'extended', 'flow_only_2s', 'flow_only_extended',
          'flow_only_prefix', 'flow_only_last200ms', 'no_http_2s')


def observe(job):
    """Retain one flag record per cut, separately from the training labels."""
    part, records, j = job
    flags = []
    nonflow = set()

    class Observed(DensityStream):
        def cut(self, key, t, batch, sources):
            if any(e['source'] != 'flow' for e in batch):
                nonflow.add(key)
            result = super().cut(key, t, batch, sources)
            _, old, basic, full = result
            tick, history, _ = self.core.state.stream.rows[key]
            if full is None:
                flags.append((1, 0, 0, 0, 0, 0, 0, 0))
            else:
                d.check(history and len(basic) == 703 and len(full) == 747, 'feature dimensions')
                # HTTP symbol tuples start with the method rather than the source.
                kinds = {'http' if len(SYMBOLS[s]) == 3 else SYMBOLS[s][0] for _, s, _ in history}
                short = {SYMBOLS[s][0] for a, s, _ in history if a >= (tick-4)*.05}
                only = kinds == {'flow'}
                d.check(key in nonflow or only, 'unexpected source')
                d.check(bool(self.resources[key]) == ('http' in kinds), 'history mismatch')
                flags.append((1, 1, old is None, only, only and old is None,
                              key not in nonflow, short == {'flow'}, 'http' not in kinds))
            return result

    # Only the constructor binding changes, in this worker for this call.
    with patch.object(d, 'DensityStream', Observed), d.threadpool_limits(limits=1):
        split, mode, (x, y, available, _, _), stats = d.collect(job)
    d.check((part, d.MODES[j]) == (split, mode), 'job identity')
    d.check(x.shape == (stats['rows'], 747), 'wrong row count')
    d.check(len(flags) == len(y) == len(available) == stats['cuts'], 'cut alignment')
    table = {f'q{i}': Counter(dict.fromkeys(FIELDS, 0)) for i in range(6)}
    for q, ok, row in zip(y, available, flags, strict=True):
        d.check(row[1] == ok, 'availability')
        table[f'q{q}'].update(dict(zip(FIELDS, map(int, row), strict=True)))
    counts = total(table.values())
    d.check(stats == {k:counts[k] for k in ('cuts', 'rows', 'extended')}, 'collector totals')
    return part, mode, counts, table


def total(counters):
    out = Counter(dict.fromkeys(FIELDS, 0))
    for counter in counters:
        out.update(counter)
    return out


def audit(root):
    d.load(PIN)
    expected = json.loads((d.HERE/'density/selection.json').read_bytes())['parts']
    parts = dict(zip(PARTS, d.split(d.runs(root, 'r05')), strict=True))
    d.check(len(d.MODES) == 12 and set(parts) == set(expected), 'split and modes')
    report = {}
    jobs = [(k, parts[k], j) for j in range(len(d.MODES)) for k in PARTS]
    # Two workers plus coordinator. No fitting and no external connections.
    with ProcessPoolExecutor(max_workers=2) as pool:
        for part, mode, counts, table in pool.map(observe, jobs):
            d.check({k:counts[k] for k in ('cuts', 'rows', 'extended')} == expected[part][mode],
                    'disagreement with selection.json')
            print(part, mode, counts['rows'], counts['flow_only_2s'], flush=True)
            report.setdefault(part, {})[mode] = dict(counts=counts, by_phase=table)
    groups = {}
    for part in PARTS:
        d.check(set(report[part]) == set(expected[part]), 'incomplete coverage')
        data = report[part].values()
        groups[part] = dict(
            records=len(parts[part]), modes=report[part],
            counts=total(v['counts'] for v in data),
            by_phase={f'q{q}':total(v['by_phase'][f'q{q}'] for v in data) for q in range(6)})
    return dict(archive_sha256=ARCHIVES['r05'][1], density_selection_sha256=PIN, groups=groups)


if __name__ == '__main__':
    d.check(sys.argv[2:] in ([], ['--write']), 'arguments')
    result = audit(Path(sys.argv[1]))
    path = HERE / 'support155.json'
    if sys.argv[2:]:
        with path.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write('\n')
    d.check(result == json.loads(path.read_bytes()), 'record mismatch')
    print(d.sha(path))
