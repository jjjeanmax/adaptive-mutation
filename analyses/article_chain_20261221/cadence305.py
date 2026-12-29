"""Post-hoc control. Reuse 305 arrival times without estimating a new latency."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit305 as a

RULES = ('issued','current','every_after','every')


def run(folder):
    root = a.HERE
    source = a.archive(folder)
    audit = json.loads((root/'audit305.json').read_bytes())
    totals = defaultdict(Counter)
    cells = defaultdict(Counter)
    diff = defaultdict(Counter)
    for mode in ('clean','loss','burst'):
        path = 'trace305_'+mode+'.z'
        trace = (root/path).read_bytes()
        old = (root/(mode+'95_trace.json')).read_bytes()
        a.check(a.sha256(trace).hexdigest() == audit['traces'][path] and
                a.sha256(old).hexdigest() == audit['checks'][mode]['prior_sha256'], mode)
        it = a.iter_unpack('<Q5B', a.decompress(trace))
        for uid, data in json.loads(old)['runs'][36:]:
            profile, times, states, _ = source[uid]
            end = 0
            for i, row in enumerate(data):
                lag, issued, _, current, _, _ = next(it)
                cut = (4+i)*a.TICK
                end = max(cut, end) + lag
                request = (4+i-i%4)*a.TICK
                a.check(end < request+5*a.TICK, 'deadline')
                if end >= a.END:
                    continue
                actual = bisect_right(times,end)-1
                stable = bisect_left(times,request)-1 == actual
                phase = states[actual]
                # At the request cut keep the standard optional waiting decision.
                after = row[1] if i%4 else issued
                calls = (issued,current,after,row[1])
                for name, value in zip(RULES,calls):
                    result = 'unknown' if value==6 else 'hit' if value==phase else 'wrong'
                    for key in ('all','stable' if stable else 'changed',mode):
                        totals[key,name][result] += 1
                    cells[mode,profile,phase,name][result] += 1
                if current != after:
                    a.check(i%4 >= 2 or issued != 6, 'same response expected')
                    diff['all']['n'] += 1
                    diff['all']['current_only'] += int(current==phase)
                    diff['all']['every_after_only'] += int(after==phase)
                    diff['all']['both_missed'] += int(phase not in (current,after))
        a.check(next(it,None) is None, 'incomplete')
        for rule in RULES[:2]:
            t = totals[mode,rule]
            a.check([sum(t.values()), t['hit'], t['wrong'], t['unknown']] ==
                    audit['checks'][mode]['totals']['use'][rule][:4], 'totals')
    for (_,_,_,rule), t in cells.items():
        n = sum(t.values())
        diff[rule]['cells'] += 1
        diff[rule]['passed'] += int(t['hit']*5 >= 4*n and t['wrong']*20 <= n)
    a.check(len(cells)==54*4,'cells')
    return dict(control=diff, groups={'/'.join(k):v for k,v in totals.items()},
                cells={'/'.join(map(str,k)):v for k,v in cells.items()})


if __name__ == '__main__':
    result = run(Path(sys.argv[1]))
    data = json.dumps(result, indent=1, sort_keys=True)+'\n'
    path = a.HERE/'cadence305.json'
    if not path.exists():
        with path.open('x', newline='\n') as f:
            f.write(data)
    a.check(path.read_text() == data,'recalculation')
    print(result['control'])
    for k,t in result['groups'].items():
        if k.startswith(('all/', 'changed/')):
            print(k, t)
