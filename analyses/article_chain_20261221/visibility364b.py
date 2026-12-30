"""Post hoc ceiling on timely recall when no request means no inference."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import adjacent364b as src
from adjacent364b import require, a, c


def bounds(forecast):
    counts = Counter()
    failures = []
    transitions = Counter()
    for (group,profile,entry), (g,p,shift,lines) in zip(forecast,src.samples(True),strict=True):
        require((group,profile) == (g,p))
        if group != 'paired':
            continue
        total, good, excluded, offsets = Counter(), Counter(), Counter(), Counter()
        for line,plans in zip(lines,entry,strict=True):
            for i,(event,masks) in enumerate(zip(line,plans['4/32'],strict=True)):
                q = event[2]
                answer = masks[-1]
                total[q] += 1
                offsets[q,i % 32] += 1
                require(c.visible('4/32',i,shift) == (answer is not None))
                good[q] += int(answer == 1 << q)
                excluded[q] += int(answer is not None and not answer & (1 << q))
                if i and line[i-1][2] != q:
                    transitions[q,'n'] += 1
                    transitions[q,'absent'] += int(answer is None)
        full = len(total) == 6
        failed = sorted(q for q,n in total.items() if 5*good[q] < 4*n or 20*excluded[q] > n)
        counts['failed'] += int(bool(failed))
        counts['failed_six'] += int(bool(failed) and full)
        def lost(q,b):
            return sum(offsets[q,(k-b)%32] for k in range(4))
        impossible = []
        for b in range(32):
            impossible.append(any(5*lost(q,b) > n for q,n in total.items()))
        count = sum(impossible)
        counts['offsets'] += 32
        counts['impossible_offsets'] += count
        counts['any_offset_fails'] += int(count > 0)
        counts['all_offsets_fail'] += int(count == 32)
        counts['impossible_actual'] += int(impossible[shift % 32])
        counts['impossible_actual_six'] += int(impossible[shift % 32] and full)
        require(not impossible[shift%32] or failed)
        if failed:
            failures.append(dict(profile=profile, six=full, impossible_offsets=count,
                phases=[dict(q=q,total=total[q], visible=total[q]-lost(q,shift),
                             exact=good[q], excluded=excluded[q],
                             needed=(4*total[q]+4)//5) for q in failed]))
    require(counts['failed'] == 4 and counts['failed_six'] == 2)
    return dict(counts=counts,failures=failures, first_visible=[
        [q, transitions[q,'n']-transitions[q,'absent'], transitions[q,'n']] for q in range(6)])


def main():
    rows, seal = src.forecast()
    require(a.encode(seal) == a.encode(json.loads((HERE/'seal364b.json').read_bytes())))
    require(a.encode(dict(seal=seal['sha256'],**src.score(rows))) ==
            a.encode(json.loads((HERE/'results364b.json').read_bytes())))
    data = bounds(rows)
    path = HERE/'visibility364b.json'
    if path.exists():
        require(a.encode(json.loads(path.read_bytes())) == a.encode(data))
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    print(data)


if __name__ == '__main__':
    main()
