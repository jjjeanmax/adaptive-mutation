"""Verify PLAN347 corrections from the sealed 346 outputs and raw chronology.

No model or official scoring imports. Run python -I -B check347.py.
Returned identities used to score are not the identities at issue time.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import clock132
from source346 import ROOT, compact, own, check

PIN = '029a772645499ae5f00f56ccee946b88b72191f25ee2d41d38f3ae285a238a40'
MODES = ('full','codes','route_codes')
ARMS = ('D','M','supported','reserve')


def decode(row):
    d,_,u,m,_ = row
    change = m == 1 and (d & 2) != 0
    return (d, m, 3 if change and u & 2 else m, 3 if change else m)


def chronology(rec):
    """Split at times of zero outstanding requests. Keep replies past cutoff."""
    events = sorted((e for e in rec['events'] if e['source']=='http'
                     and e['target']!='peer'), key=lambda e:e['received_s'])
    arrivals = [(e['received_s'],i,None,e['status']) for i,e in enumerate(events)]
    arrivals += [(r['time_s'],None,own.ACTORS.index(r['actor']),r['status'])
                 for r in rec['clients']]
    arrivals.sort(key=lambda t:t[0])
    check(all(a[0]<b[0] for a,b in zip(arrivals,arrivals[1:])))
    queue=0
    start=0
    cutoff=rec['observation_end_s']
    states=[x['time_s'] for x in rec['truth']]
    for i,(_,j,_,_) in enumerate(arrivals):
        queue += 1 if j is not None else -1
        check(0<=queue<=2)
        if not queue:
            piece=arrivals[start:i+1]
            start=i+1
            slots=[(j,rec['truth'][bisect_right(states,t)-1]['state'])
                   for t,j,_,_ in piece if j is not None and t<cutoff]
            if slots:
                yield piece,slots
    check(queue==0)


def solutions(block):
    """Exhaustively try assignments within this block after all returns.

    All labels are computed using full service codes in every mode.
    """
    size=len(block)//2
    check(size<18)
    feasible=[]
    for choice in product((0,1),repeat=size):
        it=iter(choice)
        pending=[None,None]
        for _,j,side,status in block:
            if j is not None:
                line=next(it)
                if pending[line] is not None:
                    break
                pending[line]=status
            else:
                if pending[side]!=status:
                    break
                pending[side]=None
        else:
            feasible.append(choice)
    check(feasible)
    return feasible


def issue_lines(block, hidden):
    """Feasible current assignments strictly before consuming this status."""
    paths={(None,None)}
    for _,j,line,status in block:
        if j is None:
            paths={((x,None) if line else (None,y))
                   for x,y in paths if (y if line else x) in (0,status)}
        else:
            open_left=any(x is None for x,y in paths)
            open_right=any(y is None for x,y in paths)
            yield j,(open_left,open_right)
            mark=0 if hidden and j%16<4 else status
            paths={(mark,y) for x,y in paths if x is None} | {
                   (x,mark) for x,y in paths if y is None}
        check(paths)


def corrected(row, feasible):
    left=decode(row[:5])
    right=decode(row[5:10])
    active=[x for x,t in zip((left,right),feasible) if t]
    check(active)
    common=active[0] if len(active)==1 else tuple(x|y for x,y in zip(left,right))
    check(common[:2]==(row[10],row[13]))
    for use,stored in zip(feasible,(left,right)):
        if not use:
            check(stored==(63,)*4)
    for k in (2,3):
        delta=(left[k] ^ left[1]) | (right[k] ^ right[1])
        check((row[13]|delta)==common[k])
    return left,right,common


def metrics(q,mask,old):
    true=1<<q
    return (1,int(mask==true),int(not mask & true),
            int(bool(old & true) and not mask & true))


def add(values,more):
    for i,v in enumerate(more):
        values[i]+=v


def ok(t):
    return all(5*x>=4*n and 20*e<=n for n,x,e,_ in t)


def evaluate(known,unknown,view,k):
    per=[[0]*4 for _ in range(6)]
    for a,b,q in known:
        row=a[2] if view=='common' else a[b]
        add(per[q],metrics(q,row[k],row[0]))
    scores=[sum(col) for col in zip(*per)]
    margins=[[5*x-4*n,n-20*e] for n,x,e,_ in per]
    low=scores.copy()
    high=scores.copy()
    for block in unknown:
        options=[]
        for option in block:
            vals=[[0]*4 for _ in range(6)]
            for a,b,q in option:
                row=a[2] if view=='common' else a[b]
                add(vals[q],metrics(q,row[k],row[0]))
            options.append(vals)
        sums=[[sum(c) for c in zip(*v)] for v in options]
        add(low,[min(c) for c in zip(*sums)])
        add(high,[max(c) for c in zip(*sums)])
        for q,groups in enumerate(zip(*options)):
            margins[q][0]+=min(5*x-4*n for n,x,e,_ in groups)
            margins[q][1]+=min(n-20*e for n,x,e,_ in groups)
    complete=all(row[0] for row in per)
    return per,scores,low,high,complete,ok(per),all(min(v)>=0 for v in margins)


def check_all():
    own.ARCHIVES['r04']=clock132.SCHEDULES['r04'][:3]
    archive=compact(ROOT/'forecast346.z',PIN)['records']
    tallies=defaultdict(Counter)
    details=defaultdict(Counter)
    split=defaultdict(lambda:[[0]*4 for _ in range(6)])
    counts=Counter()
    phases=defaultdict(lambda:[[0]*4 for _ in range(6)])
    for src in ('r04','r05','r06'):
        selected=[x for x in own.runs(ROOT,src) if x.get('split') not in ('train','validation')]
        for rec,sealed in zip(selected,archive[src],strict=True):
            blocks=[]
            for block,slots in chronology(rec):
                assignments=solutions(block)
                blocks.append((slots,assignments,dict(issue_lines(block,False)),
                               dict(issue_lines(block,True))))
            for mode,(last,stop,hexdata) in zip(MODES,sealed,strict=True):
                raw=bytes.fromhex(hexdata)
                check(stop is None and last*25==len(raw))
                known=[]
                unknown=[]
                seen=0
                for slots,assignments,full,loss in blocks:
                    lines=full if mode=='full' else loss
                    alternatives=[]
                    for ix,(j,phase) in enumerate(slots):
                        check(seen==j)
                        seen+=1
                        opts=corrected(raw[j*25:j*25+15],lines[j])
                        owners={a[ix] for a in assignments}
                        check(all(lines[j][b] for b in owners))
                        if len(owners)==1:
                            b,=owners
                            known.append((opts,b,b*phase))
                        else:
                            alternatives.append((ix,opts,phase))
                    if alternatives:
                        unknown.append([[(opts,a[ix],a[ix]*phase) for ix,opts,phase in alternatives]
                                        for a in assignments])
                check(seen==last)
                counts[mode]+=seen
                for view in ('line','common'):
                    for k,arm in enumerate(ARMS):
                        per,scores,low,high,complete,passes,robust=evaluate(known,unknown,view,k)
                        key=mode+'/'+view+'/'+arm
                        if k==0:
                            original=passes,robust
                        if k==1:
                            prior=passes,robust
                        for agg in (tallies[key],details[src+'/'+key]):
                            for name,vals in (('known',scores),('min',low),('max',high)):
                                for field,v in zip(('n','exact','excluded','new'),vals):
                                    agg[name+'_'+field]+=v
                            if complete:
                                agg.update(six=1,pass_known=int(passes),pass_robust=int(robust),
                                    lost_known=int(original[0] and not passes),
                                    lost_robust=int(original[1] and not robust))
                                if k>=2:
                                    agg.update(vs=int(prior[0] and not passes),
                                               vs_robust=int(prior[1] and not robust))
                        for dst,inc in zip(phases[key],per):
                            add(dst,inc)
                        for dst,inc in zip(split[src+'/'+key],per):
                            add(dst,inc)
    check(all(counts[k]==204786 for k in MODES))
    check(all(t['known_n']==202466 and t['six']==46 for t in tallies.values()))
    return dict(rows=counts,totals=tallies,phases=phases,sources=details,split=split)


def verify(result, file):
    """Compare only after fully independent replay and scoring."""
    doc=json.loads(file.read_bytes())
    check(doc['sha256']==PIN)
    fields=0
    for key,nums in result['sources'].items():
        bounds=doc['bounds'][key]
        for field in ('n','exact','excluded','new'):
            check(nums['known_'+field]==doc['known'][key][field])
            fields+=1
            for bound in ('min','max'):
                actual='n' if field=='n' else field+'_'+bound
                check(nums[bound+'_'+field]==bounds[actual])
                fields+=1
        for local,ext in [('six','n'),('pass_known','known'),('pass_robust','robust'),
                          ('lost_known','regressed'),('lost_robust','regressed_robust')]:
            check(nums[local]==doc['gates'][key][ext])
            fields+=1
        if key.endswith(('/supported','/reserve')):
            check(nums['vs']==doc['vs_M'][key]['lost'])
            check(nums['vs_robust']==doc['vs_M'][key]['lost_robust'])
            fields+=2
        for q,vector in enumerate(result['split'][key]):
            row=doc['known'][key+'/q'+str(q)]
            check(vector==[row[f] for f in ('n','exact','excluded','new')])
            fields+=4
    return fields


if __name__=='__main__':
    result=check_all()
    if '--compare' in sys.argv:
        print('comparisons',verify(result,HERE/'adjust347.json'))
    if '--all' in sys.argv:
        print(json.dumps(result,indent=2))
    else:
        print('mode/view/rule    exact excluded new  six-pass robust  bounds(exact/excluded/new)  q0-exact q1-excluded')
        for key,row in result['totals'].items():
            print(key,*(row[k] for k in ('known_exact','known_excluded','known_new','pass_known','pass_robust')),
                  *(str(row['min_'+field])+'..'+str(row['max_'+field])
                    for field in ('exact','excluded','new')),
                  result['phases'][key][0][1],result['phases'][key][1][2])
