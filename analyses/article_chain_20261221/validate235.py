"""Check both score cuts, including the case without any marker, outside the timer."""
import json
from pathlib import Path
import sys

import live234b as b
import score234 as s
from phase_request_early_history import EarlyHistory, NotifiedHistory
from phase_request_source_choice import SourceChoice, resolve


def verify(root):
    sys.path.insert(0, str(b.HERE.parents[1]/'.venv'/'local230'))
    from phase_request_compact_tree import CompactModel, NATIVE
    b.check(NATIVE)
    model = CompactModel(json.loads(b.f.MODEL.read_bytes()))
    expected = s.load()
    prior = b.prev.load()
    count = 0
    for i, record in enumerate(b.f.m.source(root)):
        for mode in b.MODES:
            key = f'{i}/{mode}'
            base = b.prev.cap.decode(prior.pop(key))
            disputed = {j for j, x in enumerate(base) if x[2]}
            groups = b.workload(record, i, mode, disputed)
            for arm, hide in [('original', False), ('original', True), ('notice', False)]:
                target = s.h.decode(expected[key+'/'+arm])
                tracker = NotifiedHistory(model) if arm == 'notice' else EarlyHistory(model)
                alert = s.h.alerts(record, 0) if arm == 'notice' else None
                source = SourceChoice(b.JOBS, (0, 1))
                tasks = [b.numbers(p, None) for p in source.callers]
                j = 0
                for at, calls, receipts, ledger, producers, sibling in groups:
                    jobs = [next(tasks[k]) for k in producers]
                    proof = tuple(source.read(q, m) for q, m, _ in jobs)
                    b.check(proof == tuple(producers))
                    if hide:
                        proof = (-1,)*len(calls)
                    shown = calls if sibling is None else (calls[0]._replace(before=sibling),)
                    note = None
                    if alert and alert[1] < at:
                        note, alert = alert, None
                    masks = tracker.select(at, shown, receipts, proof, notice=note)
                    b.check(len(masks) == len(calls))
                    for pair in masks:
                        wanted = target[j]
                        if hide:
                            wanted = resolve(wanted, base[j][2:], 0, -1)
                        if pair != wanted:
                            raise ValueError((key, arm, j, pair, wanted, hide))
                        count += 1
                        j += 1
                    tracker.reconcile(*ledger)
                b.check(j == len(target) == len(base))
    b.check(not prior and count == 36528)
    return count


if __name__ == '__main__':
    b.check(len(sys.argv) == 2)
    print(verify(Path(sys.argv[1])))
