"""Independent r06 count for six archive rules. Only the first five columns are used."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit91 import DUE, HORIZON, PROFILES, check, read, runs
from audit95 import FIELDS, GATES, gate
from horizon94 import MODES

METHODS = ['recurrence', 'duration', 'doubled', 'onset']
RULES = ('instant', 'duration', 'doubled', 'selective95', 'selective', 'strict')


def table():
    return {m:[dict.fromkeys(FIELDS, 0) for _ in range(6)] for m in RULES}


def count(cells, log, ts, qs):
    """Sweep both reference clocks. Queue only decisions awaiting a second response."""
    check(len(log) == 477 and len(ts) == len(qs) > 0 and ts[0] < 200_000_000)
    check(all(a < b for a,b in zip(ts, ts[1:])) and all(type(q) is int and 0 <= q <= 5 for q in qs))
    end = opened = received = 0
    pending = []
    for i, row in enumerate(log):
        lag, base, duration, doubled, onset = row[:5]
        check(type(lag) is int and lag > 0)
        check(all(type(k) is int and 0 <= k <= 6 for k in (base, duration, doubled, onset)))
        cut = (4+i)*50_000_000
        # All service times count, even when no rule uses the response.
        end = max(cut, end) + lag
        if i % 4 == 0:
            anchor = cut
            while opened+1 < len(ts) and ts[opened+1] < anchor:
                opened += 1
            q = qs[opened]
            replies = {'instant':base, 'duration':duration, 'doubled':doubled}
            for method in RULES[3:]:
                other = onset if method == 'selective95' else duration
                if base != 6 and base == other:
                    replies[method] = base
                elif i+1 == len(log):
                    # No next row. Retain the request in its original denominator.
                    cells[method][q]['n'] += 1
                    cells[method][q]['unknown'] += 1
                else:
                    pending.append(method)
        elif pending:
            check(i % 4 == 1)
            refresh = {'selective95':base, 'selective':duration,
                       'strict':duration if duration == base else 6}
            replies = {m:refresh[m] for m in pending}
            pending.clear()
        else:
            continue
        while received+1 < len(ts) and ts[received+1] <= end:
            received += 1
        timely = end <= anchor+DUE
        for method, call in replies.items():
            c = cells[method][q]
            c['n'] += 1
            # A change followed by a return cannot recover a cut.
            c['hit'] += call == q and opened == received and timely and end < HORIZON
            c['unknown'] += call == 6
            c['wrong'] += call not in (q, 6)
            if end < HORIZON:
                actual = qs[received]
                use = cells[method][actual]
                use['use_n'] += 1
                use['use_hit'] += call == actual and timely
                use['use_wrong'] += call not in (actual, 6)
                use['use_unknown'] += call == 6
    check(not pending)


def audit(mode, records):
    trace = read(mode+'96_trace')
    check(trace['mode'] == mode and trace['methods'] == METHODS and len(trace['runs']) == 252)
    logs = dict(trace['runs'][36:])
    check(set(logs) == set(records) and len(records) == 216)
    out = {p:table() for p in PROFILES}
    for uid, (p,ts,qs) in records.items():
        count(out[p], logs[uid], ts, qs)
    return out


def verify(mode, tables, saved):
    totals = {m:dict.fromkeys(FIELDS+GATES, 0) for m in RULES}
    for p in PROFILES:
        for m in RULES:
            expected = saved['profiles'][p][m]
            check(len(expected) == 6)
            for q, row in enumerate(tables[p][m]):
                cut, use = gate(row,''), gate(row,'use_')
                for key in FIELDS:
                    value, observed = expected[q][key], row[key]
                    if type(value) is not int or observed != value:
                        raise ValueError((mode,p,m,q,key,'recount',observed,'saved',value))
                    totals[m][key] += observed
                totals[m]['pass_cut'] += cut
                totals[m]['pass_use'] += use
                totals[m]['pass_both'] += cut and use
    check(all(c['n'] == 25920 for c in totals.values()))
    return totals


if __name__ == '__main__':
    root, = sys.argv[1:]
    records = runs(Path(root))
    print(*FIELDS, *GATES)
    both = dict.fromkeys(RULES, 0)
    for mode in MODES:
        sums = verify(mode, audit(mode, records), read(mode+'96_result'))
        for m in RULES:
            print(mode, m, 'OK', *sums[m].values(), flush=True)
            both[m] += sums[m]['pass_both']
    print('Both criteria at both times out of 108', both)
