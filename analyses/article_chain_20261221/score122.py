"""Paired scoring. Verify raw codes before joining any phase labels."""
from bisect import bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit122
import measure122 as r
from measure122 import s, m, order, ALL, NAMES, CONTROL, HERE, sha, z, require
from score121 import GRID, DUE, visible, STEP

PINS={'single':'bd554db00761e3ffd6408b127f878f02e70c70370f48a6632a5eb031ef0cf845',
      'bursts':'fbe731e2e3fa576a1b2cccfcf94d7af7652dd4e5218d0f216c31d2bceba85df0'}
FILTERS=('train/new_prefix','train/new_edge','all_r05/new_prefix','all_r05/new_edge')
SLOW=5_000_000


def restore(root,mode):
    name=mode+'122_trace'
    doc=z.read(name)
    require(sha(HERE/(name+'.json'))==PINS[mode] and doc['files']==r.pins(mode) and
            doc['mode']==mode and doc['names']==list(NAMES)==list(audit122.RULES),'binding')
    data,_=s.restore(root,mode)
    group=[]
    costs=[]
    for (record,calls,raw,messages),saved in zip(data,doc['runs'],strict=True):
        audit122.check_stream(calls,raw,messages,saved)
        codes,extra=m.decode(saved[1]),m.decode(saved[2])
        costs.extend(extra)
        rows=[[a+e,b+e,*v] for (a,b,*v),e in zip(raw,extra,strict=True)]
        group.append((record,calls,rows,messages,codes))
    costs.sort()
    n=len(costs)
    require(n==103032,'population')
    return group,dict(n=n,median=costs[n//2-1:n//2+1],p95=costs[(95*n-1)//100],maximum=max(costs))


def repeated(fresh,pad):
    group=[]
    for record,base,rows,_,codes in fresh:
        raw=[[a+pad,b+pad,*v] for a,b,*v in rows]
        _,times,_=z.s.timed([row[:6] for row in raw])
        calls={k:[] for k in ALL}
        for i,row in enumerate(codes):
            for name,q in zip(ALL,(*(base[k][i][4] for k in CONTROL),*row),strict=True):
                off=base[name][i][3] if name=='agree' else 0
                t=(i+4)*STEP
                at=times[i+off]
                calls[name].append((t,at,z.s.old.guarded(q,t,at,i+off==476),off,q))
        group.append((record,calls,raw))
    return group


def comparison(older,new):
    return Counter(a+'_'+b for a,b in zip(older,new,strict=True) if a!=b)


def diagnostics(group,banks):
    results={k:dict(first_250_slow=Counter(),changes_vs_ten=Counter(),changes_vs_veto=Counter(),
                    order={f:Counter() for f in FILTERS},transitions=[Counter() for q in range(6)])
             for k in ALL}
    warnings={k:set() for k in ALL}
    for record,answers,_ in group:
        ref=z.stats.reference(record)
        ts,qs=ref
        seq=order.sequence(ref)
        new=[(j,[v for v in labels if v in FILTERS]) for j,_,labels in order.contexts(seq,banks)]
        idx=[bisect_right(ts,use)-1 for use in GRID]
        states={}
        for name,calls in answers.items():
            d=results[name]
            changes=order.outcomes(ref,calls)[0]
            if record['scenario']==0 and any(v[4] not in (0,6) for v in calls):
                warnings[name].add(record['run_id'])
            for j,labels in new:
                d['transitions'][seq[j]].update(n=1,timely=changes[j]['timely'])
                for label in labels:
                    d['order'][label].update(changes[j])
                    d['order'][label]['n']+=1
            state=states[name]=[]
            delivered=visible([(t,a,q) for t,a,_,_,q in calls],GRID)
            for use,i,item in zip(GRID,idx,delivered,strict=True):
                kind=('absent' if not item else 'correct' if item[2]==qs[i]
                      else 'uncertain' if item[2]==6 else 'wrong')
                state.append(kind)
                if record['profile']=='slower_agent' and use-ts[i]<DUE:
                    d['first_250_slow'][kind]+=1
        for name,d in results.items():
            for old in ('ten','veto'):
                d['changes_vs_'+old].update(comparison(states[old],states[name]))
    for name,d in results.items():
        d['new_alarms_vs_ten']=len(warnings[name]-warnings['ten'])
        require(d['first_250_slow'].total()==4331 and sum(v['n'] for v in d['transitions'])==2594
                and [d['order'][f]['n'] for f in FILTERS]==[174,14,91,5],'order')
    return results


def tally(tables,field):
    require(len(tables)==2 and all(t.keys()==set(ALL) for t in tables),'two schedules')
    ids=tables[0]['ten'].keys()
    require(all(v.keys()==ids for table in tables for v in table.values()),'paired coverage')
    out={}
    for k in ALL:
        a,b=({i for i,v in t[k].items() if v[field]} for t in tables)
        out[k]=dict(single=len(a),bursts=len(b),joint=len(a&b))
    return out


def evaluate(group,banks):
    exposure=z.score.risk.aggregate(group,ALL)['total']
    data=z.score.evaluate(group,ALL,0,exposure)
    details=diagnostics(group,banks)
    k='refresh'
    gate=s.gate(dict(data,mix=data[k]),dict(exposure,mix=exposure[k]),dict(details,mix=details[k]))
    for name,item in data.items():
        for base in ('veto','ten'):
            changes=details[name]['changes_vs_'+base]
            for state in ('correct','wrong','uncertain','absent'):
                delta=item['grid']['total'][state]-data[base]['grid']['total'][state]
                require(delta==sum(n*(int(b==state)-int(a==state))
                        for event,n in changes.items() for a,b in [event.split('_')]),'conservation')
        if name in NAMES:
            require(set(details[name]['changes_vs_veto'])<={'uncertain_correct','uncertain_wrong'},
                    'new class over definite')
    return dict(results=data,diagnostics=details,gate=gate,exposure=exposure)


def mode_result(root,mode):
    banks,_=order.training(root)
    fresh,extra=restore(root,mode)
    group=repeated(fresh,0)
    result=evaluate(group,banks)
    result.update(trace=PINS[mode],extra_ns=extra)
    pairs={q:{k:{} for k in ALL} for q in (3,5)}
    for (record,answers,_),(_,_,_,messages,_) in zip(group,fresh,strict=True):
        s.match(record,answers,messages,pairs)
    # Use ordered lists instead of private run keys in the portable per-mode result.
    from hashlib import sha256
    result['pairs']={}
    for q,n in ((3,26),(5,7)):
        items=pairs[q]
        ids=sorted(items['ten'])
        require(len(ids)==n and all(v.keys()==set(ids) for v in items.values()),'matching')
        result['pairs'][str(q)]=dict(cohort=sha256(m.pack(ids)).hexdigest(),
                                   data={k:[items[k][i] for i in ids] for k in ALL})
    print(mode,result['gate'],flush=True)
    result['delay5']=evaluate(repeated(fresh,SLOW),banks)
    return result


def joint():
    out={}
    a,b=(z.read(mode+'122_result') for mode in m.MODES)
    for q in ('3','5'):
        one,two=(r['pairs'][q] for r in (a,b))
        require(one['cohort']==two['cohort'],'changed cohort')
        tables=[{name:dict(enumerate(rows)) for name,rows in t['data'].items()} for t in (one,two)]
        out[q]={k:tally(tables,k) for k in s.pairs.FIELDS}
    return out


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in (*m.MODES,'joint'),'schedule')
    with localcontext() as ctx:
        ctx.prec=60
        if mode=='joint':
            z.stats.write('joint122_result',joint(),flags)
        else:
            result=mode_result(Path(root),mode)
            z.stats.write(mode+'122_result',result,flags)
            print(result['delay5']['gate'])
