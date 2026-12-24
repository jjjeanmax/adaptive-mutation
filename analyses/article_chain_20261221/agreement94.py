"""Additional replay of the frozen responses. No change to the original answers."""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from audit91 import PROFILES, HORIZON, DUE, read, runs, check
from score94 import START, STEP, MODES, verdict, schedule

NAMES = ('instant', 'later', 'survival', 'strict', 'veto', 'wait_strict', 'wait_veto', 'repeat_veto')
FIELDS = ('n hit wrong unknown late use_n use_hit use_wrong use_unknown '
          'false_q0 use_false_q0 first_wrong first_hit first_n direct masked gained lost '
          'immediate dropped_hit dropped_wrong dropped_use_hit dropped_use_wrong').split()


def combine(now, joint, strict):
    """Never infer a phase from disagreement. An unknown current state can veto only in strict mode."""
    if now == joint or (not strict and now == 6):
        return joint
    return 6


def choices(old, initial, now, joint):
    strict = combine(now, joint, True)
    veto = combine(now, joint, False)
    first = (0, initial)
    return (first, (3, now), (3, joint), (3, strict), (3, veto),
            first if initial != 6 else (3, strict),
            first if initial != 6 else (3, veto),
            first if initial != 6 and old == initial else (3, veto))


def tabulate(log, ts, qs, extra, cells):
    clock = schedule(log)
    for i in range(0, len(log), 4):
        t = START + STEP*i
        k = bisect_left(ts,t)-1
        q = qs[k]
        stop = min(HORIZON,ts[k+1]) if k+1 < len(ts) else HORIZON
        recent = k > 0 and t-ts[k] <= START
        prior = log[i-1][1] if i else None
        now, joint = log[i+3][1:3] if i+3 < len(log) else (6,6)
        choices_at_t = choices(prior, log[i][1], now, joint)
        primary = None
        for m, (offset, call) in zip(NAMES, choices_at_t, strict=True):
            actual = None
            receipt = clock[i+offset]+extra if i+offset < len(log) else None
            mark = verdict(q, receipt, t, stop, call)
            if primary is None:
                primary = mark
            c = cells[m][q]
            c['n'] += 1
            c[mark] += 1
            c['immediate'] += int(offset == 0)
            c['direct'] += int(primary == 'wrong' and mark == 'hit')
            c['masked'] += int(primary == 'wrong' and mark == 'unknown')
            c['gained'] += int(primary != 'hit' and mark == 'hit')
            c['lost'] += int(primary == 'hit' and mark != 'hit')
            c['first_n'] += int(recent)
            c['first_hit'] += int(recent and mark == 'hit')
            c['first_wrong'] += int(recent and mark == 'wrong')
            c['false_q0'] += int(q != 0 and call == 0)
            if receipt is not None and receipt < HORIZON:
                actual = qs[bisect_right(ts,receipt)-1]
                use = cells[m][actual]
                use['use_n'] += 1
                use['use_hit'] += int(call == actual and receipt <= t+DUE)
                use['use_wrong'] += int(call not in (actual,6))
                use['use_unknown'] += int(call == 6)
                use['use_false_q0'] += int(call == 0 and actual != 0)
            if m in ('strict','veto') and joint != 6 and call == 6:
                original = verdict(q, receipt, t, stop, joint)
                c['dropped_hit'] += int(original == 'hit')
                c['dropped_wrong'] += int(original == 'wrong')
                if actual is not None:
                    c['dropped_use_hit'] += int(joint == actual and receipt <= t+DUE)
                    c['dropped_use_wrong'] += int(joint != actual)


def passed(c, prefix):
    n = c[prefix+'n']
    return n > 0 and c[prefix+'hit']*5 >= 4*n and c[prefix+'wrong']*20 <= n


def score(mode, records, extra):
    import hashlib
    log = read(mode+'94_trace')
    result = read(mode+'94_result')
    check(hashlib.sha256((HERE/(mode+'94_trace.json')).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
          == result['trace'])
    profiles = {p:{m:[Counter(dict.fromkeys(FIELDS,0)) for _ in range(6)] for m in NAMES}
                for p in PROFILES}
    observed = dict(log['runs'][36:])
    check(set(observed) == set(records) and len(observed) == 216)
    for uid, (p, ts, qs) in records.items():
        tabulate(observed[uid], ts, qs, extra, profiles[p])
    totals = {}
    for m in NAMES:
        t = Counter()
        for p in PROFILES:
            for q,c in enumerate(profiles[p][m]):
                if extra == 0 and m in NAMES[:3]:
                    ref = result['profiles'][p][m][q]
                    for name in ('n','hit','wrong','use_n','use_wrong','use_hit','unknown','late'):
                        check(c[name] == ref[name])
                c['pass_cut'] = int(passed(c, ''))
                c['pass_use'] = int(passed(c, 'use_'))
                c['pass_both'] = c['pass_cut'] * c['pass_use']
                t.update(c)
        check(t['n'] == 25920 and t['n'] == t['hit']+t['wrong']+t['late']+t['unknown'])
        totals[m] = t
    for m in ('strict','veto'):
        for field in ('hit','wrong','use_hit','use_wrong'):
            check(totals['survival'][field]-totals[m][field] == totals[m]['dropped_'+field])
    return dict(totals=totals,profiles=profiles)


if __name__ == '__main__':
    root, *flags = sys.argv[1:]
    check(flags in ([], ['--write']))
    records = runs(Path(root))
    results = {str(extra): {m:score(m, records, extra) for m in MODES} for extra in (0, 1000000)}
    if flags:
        with (HERE/'agreement94.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(results, f, sort_keys=True, indent=1)
            f.write('\n')
    else:
        check(results == read('agreement94'))
    for mode,d in results['0'].items():
        print(mode, [(name,c['pass_both']) for name,c in d['totals'].items()])
