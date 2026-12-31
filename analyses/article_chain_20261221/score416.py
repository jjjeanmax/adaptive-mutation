"""Only after a seal. Use the same labels and transition windows as 413B."""
from collections import Counter, defaultdict
import json

from capture416 import HERE, ARMS, CAD, SCHEDULES, require, cad
from score366c import labelled
from score413 import score, limits


def compare(rows):
    def aligned(pair):
        result = [None]*len(limits.ARMS)
        for x,(a,b) in zip(pair,limits.INDICES,strict=True):
            result[a] = x[0][ARMS.index('agree')]
            result[b] = x[0][ARMS.index('relative')]
        return tuple(result)
    counts = defaultdict(Counter)
    for name,row,_,out in rows:
        result = limits.bounds(row, {i:(aligned(pair),) for i,pair in out.items()})
        counts[name].update(result)
        counts['total'].update(result)
    return counts


def intervention(batch):
    refs = cad.selected()
    totals = {s:defaultdict(lambda:defaultdict(Counter)) for s in SCHEDULES}
    for rec,lines,forecasts in batch:
        truth,pairs = labelled(rec,refs[rec['run_id']],lines)
        common = set.intersection(*(set(shared) for out,shared in forecasts.values()))
        for mode,(out,_) in forecasts.items():
            dest = totals[mode]
            require(set(out)==set(truth))
            for ix,arm in enumerate(CAD):
                def metric(i):
                    lane,q,_ = truth[i]
                    x,y = out[i][ix][::1-2*lane]
                    return (int(x==1<<q and not y), int(not x),
                            int(not (x|y)&(1<<q)))
                for i in common:
                    hit,bad,ex = metric(i)
                    for tag in truth[i][2]:
                        dest[tag][arm].update(n=1,strict=hit,wrong=bad,excluded=ex)
                for i,j in pairs:
                    if i in common and j in common:
                        (h,b,e),(u,v,w) = metric(i),metric(j)
                        for tag in ('diff','diff_q'+str(truth[j][1])):
                            dest[tag][arm].update(n=1,strict=h*u,wrong=b|v,excluded=e|w)
    return totals


def evaluate(rows, batch, summary):
    result = score(rows, summary, ARMS, 'relative')
    old = json.loads((HERE/'results413b.json').read_bytes())
    for name,modes in result['groups'].items():
        for mode,tags in modes.items():
            for tag,data in tags.items():
                for a in ARMS[:5]:
                    require(data[a]==old['groups'][name][mode][tag][a])
    for modes in result['calibration'].values():
        for kinds in modes.values():
            for cells in kinds.values():
                cells['order'] = cells.pop('profile')
                cells['relative'] = cells.pop('both')
    result['against_agree'] = compare(rows)
    result['cadence'] = intervention(batch)
    return result
