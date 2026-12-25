"""Post hoc decomposition of additional errors on the frozen application grid."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
import score126 as s
from stale117 import GRID, DUE, visible, classify


def explain(root, mode):
    data, _ = s.restore(root, mode)
    result = s.z.read(mode+'126_result')
    s.require(result['trace'] == s.PINS[mode], 'replay')
    trace = s.z.read(mode+'126_trace')
    outcome = Counter()
    streams = Counter()
    phases = Counter()
    confidence = Counter()
    stages = Counter()
    changes = Counter()
    by_run = []
    for (record, calls, _), saved in zip(s.repeated(data, 0), trace['runs'], strict=True):
        ref = times, actual = s.z.stats.reference(record)
        rows, _ = s.r.unpack(saved)
        def received(name):
            return visible([(t, at, q) for t, at, _, _, q in calls[name]], GRID)
        current = Counter()
        for use, a, b in zip(GRID, received('fresh'), received('tempo'), strict=True):
            old = classify(ref, use, a)[0]
            new = classify(ref, use, b)[0]
            if old == new:
                continue
            s.require(a and b and a[:2] == b[:2], 'shared clocks')
            changes[old+'/'+new] += 1
            if old != 'uncertain' or new not in ('correct', 'wrong'):
                continue
            cut, at, predicted = b
            scores = rows[cut//s.q.STEP-4]
            s.require(scores[3] == predicted and scores[4] >= 800, 'decision origin')
            k = bisect_right(times, use)-1
            i = bisect_left(times, cut)-1
            j = bisect_right(times, at)-1
            s.require(0 <= i <= j <= k, 'clock')
            state = actual[k]
            when = ('correct' if state == predicted else
                    'wrong_at_request' if actual[i] != predicted else
                    'changed_before_receipt' if actual[j] != predicted else 'changed_after_receipt')
            outcome[when] += 1
            current[new] += 1
            phases[str(state)+'/'+str(predicted)] += 1
            stages[('first250' if use-times[k] < DUE else 'later')+'/'+new] += 1
            confidence[str(min(9, scores[4]//100))+'/'+new] += 1
            streams[record['profile']+'/'+new] += 1
        by_run.append([current['correct'], current['wrong']])
    check = result['paired']['fresh']
    s.require(all(changes[a+'/'+b] == n for a, row in check.items()
                  for b, n in row.items() if a != b), 'paired outcomes')
    s.require(outcome['correct'] == check['uncertain']['correct'] and
              outcome.total() == check['uncertain']['correct']+check['uncertain']['wrong'], 'conversion')
    return dict(trace=s.PINS[mode], totals=outcome, by_profile=streams, truth_prediction=phases,
                rounded_score_decile=confidence, stage=stages, newly_resolved_per_run=by_run,
                runs_with_any_new_error=sum(b > 0 for a, b in by_run))


if __name__ == '__main__':
    root, *flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        output = {k: explain(Path(root), k) for k in s.m.MODES}
        s.z.stats.write('explain126', output, flags)
        for k, row in output.items():
            print(k, row['totals'], row['runs_with_any_new_error'])
