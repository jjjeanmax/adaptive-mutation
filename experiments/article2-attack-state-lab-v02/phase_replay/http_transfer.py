"""Report all held-out benign-only episodes on the original 200 ms clock."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from phase_replay.benign_transfer import rows
from phase_replay.http_only import decisions, frozen, windows, GRID, check, write, observe
from phase_replay.replay import runs, targets

PIN = 'feb21c4a2b38847622ee244a5d3de356c70d7c092f54e2a124c54359fe012efa'


def summary(episodes, key):
    def stats(calls):
        count = [calls.count(i) for i in range(7)]
        return dict(n=len(calls), correct=count[0], false_active=sum(count[1:6]),
                    ambiguous=count[6], histogram=count)
    groups = {r['group'] for r in episodes}
    active = {r['group'] for r in episodes if any(0<q<6 for q in r[key])}
    last = stats([r[key][-1] for r in episodes])
    return dict(last=last, all=stats([q for r in episodes for q in r[key]]),
                groups=len(groups), groups_with_any_false=len(active),
                passes=5*last['correct']>=4*last['n'] and 20*last['false_active']<=last['n'])


def overlap(root, archive):
    # Exploratory check of current-window overlap, not full feature collisions.
    symbols = Counter()
    for r in rows(root):
        i = max(j for j,t in enumerate(GRID) if t <= r['end'])
        symbols[tuple(observe(e)[1] for e in r['events']
                      if GRID[i-1] <= e['received_s'] < GRID[i])] += 1
    counts = Counter()
    for r in runs(archive,'r05'):
        if r['split'] != 'train':
            continue
        data = sorted((observe(e) for e in r['events'] if e['source']=='http'),key=lambda v:v[0])
        prev = 0.
        for end,(q,_) in zip(GRID,targets(r,GRID)):
            code = tuple(j for t,j in data if prev<=t<end)
            if code in symbols:
                counts[q] += 1
            prev = end
    return dict(words={str(w):n for w,n in symbols.items()},
                train_by_state=[counts[i] for i in range(6)])


def evaluate(root):
    model = frozen(PIN)
    episodes = []
    for r in rows(root):
        ends = [t for t in GRID if t<=r['end']]
        check(len(ends) in (2,3),'cutoff mismatch')
        frame = list(windows(r['events'], ends))
        check(frame[-1][1]=='observed', 'no observation at primary cut')
        pred = decisions(model,frame)
        episodes.append(dict(series=r['series'],group=r['group'],
                             **{k:list(map(int,v[0])) for k,v in pred.items()}))
    result = {}
    for series in ['combined',*sorted({r['series'] for r in episodes})]:
        cohort = [r for r in episodes if series=='combined' or r['series']==series]
        result[series] = {k:summary(cohort, k) for k in ('forced','checked')}
        print(series, [a['last']['histogram'] for a in result[series].values()])
    check(result['combined']['forced']['all']['n']==2901,'window count')
    return result


if __name__ == '__main__' and len(sys.argv)==4 and sys.argv[2]=='--overlap':
    print(overlap(Path(sys.argv[1]),Path(sys.argv[3])))
elif __name__ == '__main__':
    report = evaluate(Path(sys.argv[1]))
    if len(sys.argv)>2:
        write(Path(sys.argv[2]),report)
    else:
        check(report==json.loads((HERE/'transfer_result.json').read_bytes()), 'changed results')
