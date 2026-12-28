"""Additional inspection after scoring, with no change to any masks."""
from collections import Counter
import json

import score285d as s


def inspect(step, runs, setup):
    totals = Counter()
    for job in runs:
        inputs = s.legacy.project(job['events'], 'verified_success', 'clean', step)
        marks = iter(job['readiness'])
        estimator = s.SourceAlternatives(*setup)
        technical = last = None
        openings = 0
        for at, q, receipts, notice, change, notes in inputs:
            before = estimator.estimate(at, q, receipts, notes=notes).possible
            use = technical is not None and technical.matches(q, at)
            mask = before | int(use)
            if not (mask & 1):
                s.check(q.method == 'POST' and last == 'GET' and openings == 1)
                totals[str(mask)] += 1
            r, bit, _, verified = next(inputs)
            estimator.close(r, bit, access_source=verified)
            s.check(not estimator.broken)
            technical = None
            if next(marks) is False and r.status == 409 and q.before == r.after:
                technical = s.Retry(q, at, at+1)
            if q.method == 'POST' and r.status == 200:
                openings += 1
            last = q.method
    return totals


if __name__ == '__main__':
    source = s.legacy.control.old.SOURCE
    s.check(s.a.c.digest(source) == s.SOURCE)
    runs = json.loads(source.read_bytes())['runs']
    ref = json.loads(s.DEST.read_bytes())['readiness']
    setup = s.x.f.model()
    all_steps = {}
    for step in s.legacy.control.old.STEPS:
        counts = inspect(step, runs, setup)
        s.check(sum(counts.values()) == ref[f'POST_{step}']['prior_unready']['excluded'])
        all_steps[step] = counts
    print(json.dumps(all_steps, sort_keys=True))
