"""Evaluate the frozen phase rules at request, receipt and use on shared clocks."""
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure123 as r
from measure123 import q, z, m, CONTROL, ALL, NAMES, HERE, sha, require

PINS={'single':'21a7f1b4d029f3a3e63293c6c33f8c2e89b13e0c0ba37e1f0d50854113f7f24b',
      'bursts':'964b874d7ba94857553c93c37d41353bce8ef4daa12449652992f371f6f50add'}


def restore(root,mode):
    name=mode+'123_trace'
    log=z.read(name)
    require(sha(HERE/(name+'.json'))==PINS[mode] and log['mode']==mode and
            log['files']==r.pins(mode) and log['names']==list(NAMES),'input')
    data,_=q.restore(root,mode)
    group=[]
    costs=[]
    changes=Counter()
    for (_,calls,_),(record,_,raw,messages,_),saved in zip(q.repeated(data,0),data,log['runs'],strict=True):
        changes.update(r.audit123.check(calls,messages,saved))
        codes,extra=m.decode(saved[1]),m.decode(saved[2])
        costs.extend(extra)
        rows=[[a+e,b+e,*v] for (a,b,*v),e in zip(raw,extra,strict=True)]
        group.append((record,calls,rows,messages,codes))
    costs.sort()
    n=len(costs)
    require(n==103032,'population')
    return group,dict(n=n,median=costs[n//2-1:n//2+1],p95=costs[(95*n-1)//100],
                      maximum=max(costs),replaced=changes)


def repeated(data,pad):
    group=[]
    for record,base,rows,_,codes in data:
        raw=[[a+pad,b+pad,*v] for a,b,*v in rows]
        times=z.score.risk.clocks(raw)['total']
        calls={name:[] for name in ALL}
        for i,row in enumerate(codes):
            for name,label in zip(ALL,(*(base[k][i][4] for k in CONTROL),*row),strict=True):
                off=base[name][i][3] if name=='agree' else 0
                t=(i+4)*q.STEP
                at=times[i+off]
                calls[name].append((t,at,z.s.old.guarded(label,t,at,i+off==476),off,label))
        group.append((record,calls,raw))
    return group


def comparison(ref,obs):
    delta=[]
    for a,b in zip(ref['phase'],obs['phase'],strict=True):
        lost,avoided=a['correct']-b['correct'],a['wrong']-b['wrong']
        require(lost>=0 and avoided>=0 and b['uncertain']==a['uncertain']+lost+avoided
                and a['absent']==b['absent'],'only withdrawals')
        delta.append([lost,avoided])
    require(len(delta)==6 and all(not row[0] for i,row in enumerate(delta) if i not in (1,4)),
            'phase conservation')
    drops=[]
    for (p,k,j,a),(s,l,h,b) in zip(ref['cells'],obs['cells'],strict=True):
        n=a.total()
        require((p,k,j)==(s,l,h) and n==b.total(),'cell')
        if k in (1,4) and 5*a['correct']>=4*n>5*b['correct']:
            drops.append([p,k,j,n,a['correct'],b['correct']])
    return dict(loss_and_avoided=delta,below=drops,
                local_pass=not drops and all(delta[i][1]>0 for i in (2,5)))


def evaluate(group):
    exposure=z.score.risk.aggregate(group,ALL)['total']
    data=z.score.evaluate(group,ALL,0,exposure)
    stats={k:comparison(data['fresh']['grid'],data[k]['grid']) for k in NAMES}
    alarms={k:{row['run_id'] for row,calls,_ in group if row['scenario']==0
               and any(v[4] not in (0,6) for v in calls[k])} for k in ALL}
    main='history'
    gate=q.s.gate(dict(data,mix=data[main]),dict(exposure,mix=exposure[main]),
                  dict(mix=dict(new_alarms_vs_ten=len(alarms[main]-alarms['ten']))))
    gate['conditions']['local']=stats[main]['local_pass']
    gate['passed']=all(gate['conditions'].values())
    return dict(results=data,diagnostic=stats,exposure=exposure,gate=gate)


def score(root,mode):
    data,cost=restore(root,mode)
    rows=repeated(data,0)
    result=evaluate(rows)
    result.update(trace=PINS[mode],extra_ns=cost)
    pairs={k:{name:{} for name in ALL} for k in (3,5)}
    for (record,calls,_),(_,_,_,messages,_) in zip(rows,data,strict=True):
        q.s.match(record,calls,messages,pairs)
    result['pairs']={}
    for k,n in ((3,26),(5,7)):
        items=pairs[k]
        ids=sorted(items['fresh'])
        require(len(ids)==n and all(v.keys()==set(ids) for v in items.values()),'cohort')
        result['pairs'][str(k)]=dict(cohort=sha256(m.pack(ids)).hexdigest(),
                                    data={name:[items[name][i] for i in ids] for name in ALL})
    result['delay5']=evaluate(repeated(data,q.SLOW))
    return result


def joint():
    a,b=(z.read(mode+'123_result') for mode in m.MODES)
    out={}
    for phase in ('3','5'):
        one,two=(r['pairs'][phase] for r in (a,b))
        require(one['cohort']==two['cohort'] and set(one['data'])==set(two['data'])==set(ALL),'match')
        out[phase]={name:{k:sum(v[k] and w[k] for v,w in zip(one['data'][name],two['data'][name],
                      strict=True)) for k in q.s.pairs.FIELDS} for name in ALL}
    return out


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in (*m.MODES,'joint'),'schedule')
    with localcontext() as ctx:
        ctx.prec=60
        result=joint() if mode=='joint' else score(Path(root),mode)
        z.stats.write(mode+'123_result',result,flags)
        print(mode,result.get('gate','paired'),result.get('diagnostic',{}).get('history'))
