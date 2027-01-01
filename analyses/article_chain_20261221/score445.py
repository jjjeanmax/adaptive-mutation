"""Evaluate the frozen observations in 445. Reference information stays here."""
from bisect import bisect_right
from collections import Counter
import json
import zlib

from capture442c import c,load,seal_digest,require,sequence
from score440 import bounds, render, LEN
from phase_completion_context445 import RULES
from side440 import ns,elapsed
import q2445


def permutations(row, seq, detail=None):
    """Both assignments of each unlinked pair, regardless of earlier choices."""
    refs = c.ref.compatibility(c.ref.direct(row),row['clients'])
    stamps = [s['time_s'] for s in row['truth']]
    prev = dict.fromkeys(c.ref.ACTORS,0)
    opened,returned,rows = [],[],[]
    audit = Counter()
    for t,i,e in seq:
        if i is not None:
            opened.append((t,i,e))
            continue
        returned.append(e)
        if len(returned)<len(opened):
            continue
        require(len(opened)==len(returned))
        unknown = [(t,i,x) for t,i,x in opened if refs[i][0] not in c.ref.ACTORS
                   and t<row['observation_end_s']]
        if unknown:
            require(len(unknown)==len(opened)==2 and opened[1][0]<returned[0]['time_s'])
            require(len({x['status'] for _,_,x in opened}|{r['status'] for r in returned})==1)
            require({r['actor'] for r in returned}==set(c.ref.ACTORS))
            active = [row['truth'][bisect_right(stamps,t)-1]['state'] for t,_,_ in opened]
            different = sum(int(q!=0) for q in active)
            timed = 0
            for order in (returned,returned[::-1]):
                ok = True
                for (_,_,x),r in zip(opened,order,strict=True):
                    start = ns(x['occurred_s'])-elapsed(x)
                    ok &= (prev[r['actor']]<=start+1000 and
                           ns(x['received_s'])-start<=elapsed(r)+1000)
                timed += int(ok)
            require(timed in (1,2))
            if detail:
                detail(audit,opened,different)
            audit['pairs'] += 1
            audit['pair_'+str(different)] += 1
            audit['distinct'] += different
            audit['timed_distinct'] += different*(timed==2)
            audit['timed_pairs'] += timed==2
            audit['changed'] += active[0]!=active[1]
            # One registration per actor. No restriction carries past this block.
            for pos,(_,idx,_) in enumerate(opened):
                rows.append((idx, ((0,0,0),(0,1,1)) if pos==0 else ((0,1,0),(1,0,0))))
        else:
            for _,idx,_ in opened:
                if refs[idx][0] in c.ref.ACTORS:
                    rows.append((idx,((0,c.ref.ACTORS.index(refs[idx][0]),0),)))
                else:
                    require(opened[0][0]>=row['observation_end_s'])
                    rows.append((idx,((0,0,0),)))
        for r in returned:
            prev[r['actor']] = ns(r['time_s'])
        opened,returned = [],[]
    require(not opened and not returned)
    return dict(rows),audit


def ceiling(stats, extras=()):
    n = 2*stats['pairs']
    need, limit = (4*n+4)//5,n//20
    def bound(d):
        return dict(different=d, best_min=n-(d+1)//2, safe_upper=min(n-(d+1)//2,n-d+limit),
                    need_confirmed=max(0,d-(n-need+limit)))
    return dict(**stats,n=n,need=need,limit=limit,
                order=bound(stats['distinct']),timing=bound(stats['timed_distinct']),
                **{name:bound(stats[name+'_distinct']) for name in extras})


def score_group(row, seq, predictions, edges, version):
    # Observations are identical on all admissible histories. Project out
    # closed blocks and the unused tail. bounds() still scores actual first
    # registrations per true interval on each complete compatible path.
    frames = []
    pos = 0
    for _,i,_ in seq:
        if i is None:
            frames.append(((),((0,0,0),)))
        else:
            pair = predictions[pos][version]
            frames.append(((pair,pair),edges[i]))
            pos += 1
    require(pos==len(predictions))
    return bounds(row,frames)


def breaks(row,rec,seq,predictions,training,rules):
    out = {}
    lookup = {t:data for (t,_,_),data in zip((ev for ev in seq if ev[1] is not None),
                                               predictions,strict=True)}
    for lane,role in enumerate(c.ref.ACTORS):
        times = sorted(x['time_s'] for x in row['clients'] if x['actor']==role)
        h,prev,last = (),0,None
        for r in rec['rows']:
            if r[5]!=role:
                continue
            count = bisect_right(times,r[7])
            require(count>=prev)
            h = (h + (None,)*(count-prev))[-3:]
            op,q = c.a.operation(r),r[6]
            masks = lookup[r[7]]
            if None in h:
                old = q2445.masks(training.get((h,op),Counter()))[2]
                hit = 1<<q
                names = ['gap','gap_q'+str(q)]
                if lane==0:
                    names.append('gap_routine')
                if q==2 and last==1:
                    names.append('gap_in2')
                if not old&hit:
                    names += ['old_errors','old_errors_q'+str(q)]
                for name in names:
                    g = out.setdefault(name,Counter())
                    g['n'] += 1
                    g['cut_h'] += int(old==hit)
                    g['cut_e'] += int(not old&hit)
                    for key,pair in zip(rules,masks,strict=True):
                        for label,a in ((key,pair[lane]),(key+'_union',pair[0]|pair[1])):
                            require(a>0)
                            g[label+'_h'] += int(a==hit)
                            g[label+'_e'] += int(not a&hit)
                            g[label+'_new_e'] += int(not a&hit and bool(old&hit))
            h = h[-2:]+((op,None),)
            prev,last = count+1,q
    return out


def score(blocks,pins,smoke,*,rules=RULES,detail=None,extras=()):
    source = c.inputs(False)
    groups,stats,gaps = {},{},{}
    training = q2445.fit()[0]
    for block,pin in zip(blocks,pins,strict=True):
        name,_,row,rec = next(source)
        bundle = json.loads(zlib.decompress(block))
        require(seal_digest(bundle)==pin and bundle[:2]==[name,rec['id']])
        seq = sequence(row)
        edges,audit = permutations(row,seq,detail)
        local = breaks(row,rec,seq,bundle[2],training,rules)
        for group in ('total',name):
            stats.setdefault(group,Counter()).update(audit)
            for tag,b in local.items():
                gaps.setdefault(group,{}).setdefault(tag,Counter()).update(b)
        for j,key in enumerate(rules):
            pair = score_group(row,seq,bundle[2],edges,j)
            for group in ('total',name):
                total = groups.setdefault(group,{}).setdefault(key,[[0]*LEN,[0]*LEN])
                for i in (0,1):
                    total[i] = list(map(int.__add__,total[i],pair[i]))
    data = {n:{k:render(v) for k,v in values.items()} for n,values in groups.items()}
    if not smoke:
        require(next(source,None) is None)
        control = load('results442d.json')
        gap = load('results444d.json')['groups']
        require(stats['total']['pairs']==1160 and stats['total']['timed_pairs']==1037)
        for name,versions in data.items():
            require(versions['reference']==control[name])
            for tag,b in gaps[name].items():
                if tag in gap[name]['all_hidden']:
                    a = gap[name]['all_hidden'][tag]
                    require((a['n'],a['h'][4],a['e'][4])==(b['n'],b['cut_h'],b['cut_e']))
    return dict(groups=data,ceilings={k:ceiling(v,extras) for k,v in stats.items()},gaps=gaps)
