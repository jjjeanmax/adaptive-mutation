"""Paired timing, task-local holding and reference outcomes for WAIT111."""
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import score109 as s
from score109 import HERE, pack, sha, stats, read, p, require
from verify109 import ordered
from verify111 import archived, b
from choose111 import select
from visible111 import visible
from held108 import clocks
from verify110 import summarize

VIEWS = ('total', 'parsed', 'delay5')
MODES = ('barrier', *b.CONDITIONS)
RULES = b.RULES


def saved(root, mode):
    if mode == 'barrier':
        require(sha(HERE/'barrier110_trace.json') == read('barrier110_result')['trace'],
                'reference trace')
        for n, (pair, row) in enumerate(zip(ordered(root), read('barrier110_trace')['runs'],
                                             strict=True)):
            require(n == row[0], 'pair order')
            samples = p.decode(row[4])
            for lane, record in enumerate(pair):
                yield record, [r[:2]+r[2+lane] for r in samples], row[3][lane], []
    else:
        for record, _, counts, rows, pins in archived(root, mode):
            yield record, rows, pins, counts


def replay(rows, pins):
    log, times, _ = s.timed(rows)
    stamps = clocks(rows)
    require(times == stamps['total'], 'queue clock')
    controls = set(p.METHODS)
    require(set(pins) in (controls, set(RULES)), 'missing checks')
    responses = {m: s.old.replay(log, times, m, pins.get(m), selector=select) for m in RULES}
    for m in RULES[3:]:
        for old, new in zip(responses['confirm'], responses[m], strict=True):
            require(old[:2] == new[:2] and old[3] == new[3], 'shifted decision')
            if old[4] != new[4]:
                require((old[4], new[4]) in ((0,6), (6,5)), 'invalid change')
    for basic in ('return0', 'settle5'):
        for old, a, ab in zip(responses['confirm'], responses[basic], responses['watch5'], strict=True):
            require(a == (ab if (old[4] == 0) == (basic == 'return0') else old), 'interaction')
    return responses, stamps['parsed']


def retime(rows, parsed, view):
    if view == 'total':
        return rows
    require(view in VIEWS, 'clock')
    out = []
    for i, (cut, total, _, off, q) in enumerate(rows):
        t = parsed[i+off] if view == 'parsed' else total+s.PAD
        out.append((cut, t, s.old.guarded(q, cut, t, i+off == len(rows)-1), off, q))
    return out


def describe(groups):
    good = [0]*6
    failed, cells = [], []
    phase = [Counter() for _ in range(6)]
    for profile, grids in sorted(groups.items()):
        ok = [True]*6
        for g, grid in enumerate(grids):
            for q, c in enumerate(grid):
                for pre in ('', 'use_'):
                    require(c[pre+'n'] == sum(c[pre+k] for k in ('hit','wrong','late','unknown')),
                            'incomplete group')
                cells.append([profile,q,g*50,c['n'],c['hit'],c['wrong'],
                              c['use_n'],c['use_hit'],c['use_wrong']])
                if not (s.rate(c) and s.rate(c, 'use_')):
                    failed.append(cells[-1])
                    ok[q] = False
                phase[q].update(c)
        for q, passes in enumerate(ok):
            good[q] += passes
    totals = sum(phase, Counter())
    require(len(cells) == 72 and totals['n'] == 103032, 'grid coverage')
    return dict(passed=good, failed=failed, totals=totals, phase=phase, cells=cells)


def score(cohort, method, view):
    groups = defaultdict(lambda: [[Counter() for _ in range(6)] for _ in range(4)])
    held, alerts = Counter(), Counter()
    changes = Counter()
    for profile, normal, ref, methods, parsed in cohort:
        calls = retime(methods[method], parsed, view)
        seen = False
        for i, row in enumerate(calls):
            truth, q, outcome = s.assess(groups[profile][i%4], ref, row, 0)
            seen |= q not in (0,6)
            if method in RULES[3:] and methods['confirm'][i][4] != q:
                key = 'suppress' if q == 6 else 'assign'
                changes[key] += 1
                changes[key+'_request_q'+str(truth)] += 1
                changes[key+'_routine'] += normal
                if row[1] >= s.STOP:
                    changes[key+'_outside'] += 1
                else:
                    actual = ref[1][s.bisect_right(ref[0], row[1])-1]
                    changes[key+'_receipt_q'+str(actual)] += 1
        if normal:
            alerts['routine'] += 1
            alerts['alarm'] += seen
        if view == 'total':
            held.update(visible(calls, ref))
    require(alerts['routine'] == 36, 'routine streams')
    result = describe(groups)
    result.update(changes=changes, alerts=alerts)
    if view == 'total':
        result['visible'] = {k: format(v, 'f') if isinstance(v, Decimal) else v for k,v in held.items()}
    return result


def compute(root, mode):
    require(mode in MODES, 'condition')
    trace = mode+('110' if mode == 'barrier' else '111')+'_trace.json'
    processed, timers, counts = [], [], [0,0,0]
    for record, rows, pins, sizes in saved(root, mode):
        require(set(pins) == set(p.METHODS if mode == 'barrier' else RULES), 'pin coverage')
        replies, parsed = replay(rows, pins)
        processed.append((record, replies, parsed))
        timers.extend(row[1] for row in rows)
        for i, x in enumerate(sizes):
            counts[i] += x
    roster = [r['run_id'] for r, _, _ in processed]
    require(len(roster) == len(set(roster)) == 216, 'stream coverage')
    cohort = [(r['profile'], r['scenario'] == 0, stats.reference(r), results, parsed)
              for r, results, parsed in processed]
    results = {}
    controls = read('barrier110_result')['results'] if mode == 'barrier' else {}
    with localcontext() as ctx:
        ctx.prec = 60
        for m in RULES:
            results[m] = {view: score(cohort, m, view) for view in VIEWS}
            if m in controls:
                for view, old in [('total', 'raw'), ('delay5', 'delay5')]:
                    for key in ('phase', 'totals', 'failed', 'passed', 'alerts'):
                        require(results[m][view][key] == controls[m][old][key], 'control drift')
    return dict(results=results, trace=sha(HERE/trace), roster=sha256(pack(roster)).hexdigest(),
                event_counts=counts if mode != 'barrier' else None, cycles=summarize(timers))


if __name__ == '__main__':
    folder, condition, *flags = sys.argv[1:]
    result = compute(Path(folder), condition)
    for m, views in result['results'].items():
        v = views['total']
        print(condition, m, [sum(views[name]['passed']) for name in VIEWS], v['totals']['hit'],
              v['totals']['wrong'], v['visible']['q45_hit'], v['visible']['q45_n'])
    stats.write(condition+'111_result', result, flags)
