"""Locate the earliest missed stage on the sealed rows in each failing cell."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sys
import verify311t as v


def diagnose(root,seal):
    truth = v.reference_views(root)
    limits = v.historic_limits(truth)
    raw = v.read('forecasts274d.json')
    v.require(sha256(raw).hexdigest()==v.MASKS)
    reference = json.loads(raw)['records']
    old = v.paired_archive('records277d.zb64',v.LOCK277D)[1]
    history = [v.runs('records276d.zb64',v.BASE),v.runs('records277c.zb64',v.LOCK277C),
               old['old'],old['new']]
    previous = v.paired_archive('records297.zb64',v.LOCK297)[1]
    source = {(i,m):pairs for i,m,pairs in v.segments(seal)}
    score = json.loads(v.read('score311t.json'))['time']
    totals = [Counter(),Counter()]
    gaps = []
    for i in v.FULL:
        prior,common = v.group_data(i, truth[i], reference, limits[i], history, previous)
        for m,(_,_,cut) in prior.items():
            for j,(x,y) in enumerate(source[i,m]):
                v.require(x[:4]==y[:4])
                cut[j] = min(cut[j],*x[:4])
                common[j] = min(common[j],cut[j])
        for m,(_,_,cut) in prior.items():
            for j,(pair,labels,due,cap) in enumerate(zip(source[i,m],truth[i],cut,common,strict=True)):
                q = labels[0]
                for idx,(path,r) in enumerate(zip(v.PATHS,pair,strict=True)):
                    t = totals[idx]
                    t.update(n=1,late_250ms=int(r[8]>=250000000),ties=int(r[5]==r[6]),
                             late_end=int(r[8]>=r[9]))
                    t['max_ns'] = max(t['max_ns'],r[8])
                    count = v.assess(r,q,due,cap)
                    group = score[path]['cells'][str(i)+'/'+m][q]
                    if count['correct'] and not count['common'] and 5*group['common']<4*group['n']:
                        gaps.append((path,i,m,q,j,r[5],r[6],r[8],due,cap))
    v.require(not any(history) and not any(previous.values()))
    print('Totals', *totals)
    print('arm run projection phase index issued received registered local common (ns)')
    for row in gaps:
        print(*row)


if __name__ == '__main__':
    diagnose(Path(sys.argv[1]),sys.argv[2])
