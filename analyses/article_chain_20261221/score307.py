"""Join frozen tables to inferred dispatch times; count denials and first calls."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import json
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture307 as c
from inputs307 import HERE, LAB, N, MODES, check, sha, save, records, streams, STEP, DUE, MS, BUFFER
from inputs307 import references, v, UNIT, ACTORS
from phase_lane_admission import select
from score306 import enough

RULES=('baseline','history','admission','unbound','swapped','methodless','immediate')


def add(row,code,target):
    row['n']+=1
    row['ok' if code==target else 'unknown' if code==6 else 'wrong']+=1
    return code==target


def lookup(at,trace,start,buffer):
    j=bisect_left(at,start-buffer)-1
    if j<0 or trace[j][0]+DUE<=start:
        return (0,0,(6,)*8,(0,)*8)
    return trace[j]


def score(root,part,mode):
    f=c.path(part,mode)
    pins=json.loads((HERE/'pins307.json').read_bytes())
    for name,val in pins.items():
        src=HERE/name if (HERE/name).exists() else LAB/name
        check(sha(src)==val)
    data=f.read_bytes()
    raw=c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest=sha256()
    info=Counter()
    cells,stages,pairs,confidence,totals,perrun=(defaultdict(Counter) for _ in range(6))
    rows=records(root,part)
    for i,(r,(groups,slots)) in enumerate(zip(rows,streams(rows,mode),strict=True)):
        end=0
        at,trace=[],[]
        for cut,http,clients in groups:
            digest.update(c.packet([i,cut,http,clients]))
            lag,*vs=next(raw)
            check(lag>0 and len(vs)==16)
            info['queued']+=int(cut<end)
            end=max(cut,end)+lag
            info['overdue']+=int(end>=cut+DUE)
            info['peak_ns']=max(info['peak_ns'],lag)
            info['max_elapsed_ns']=max(info['max_elapsed_ns'],end-cut)
            info['cuts']+=1
            codes,conf=tuple(vs[:8]),tuple(vs[8:])
            check(all(0<=q<=6 and 0<=z<=10000 and (q!=6)==(z>=c.p.FIX)
                      for q,z in zip(codes,conf,strict=True)))
            at.append(end)
            trace.append((cut,end,codes,conf))
        calls,labels,idx=references(r)
        profile=r.get('profile','all')
        starts=[v.clock(e['time_s']) for e in r['truth']]
        info['direct']+=len(labels)
        info['known']+=len(calls)
        info['unresolved']+=len(labels)-len(calls)
        seen=set()
        hits={}
        for k in sorted(calls,key=lambda j:r['events'][j]['received_s']):
            actor,target,m,start=calls[k]
            e=r['events'][k]
            slot=slots[actor]
            key=actor,idx[k]
            family='first' if key not in seen else 'later'
            seen.add(key)
            earlier=bisect_right(starts,start*UNIT)-1
            info['negative_start']+=int(start<0)
            info['start_after_http']+=int(start*UNIT>=v.clock(e['received_s']))
            info['changed_interval']+=int(earlier!=idx[k])
            if actor=='agent':
                info['changed_target']+=int(earlier<0 or r['truth'][earlier]['state']!=target)
            cut,ready,values,z=lookup(at,trace,start,BUFFER)
            info['no_snapshot']+=int(not ready)
            immediate=lookup(at,trace,start,0)
            table=values[4:]
            primary=select(table,cut,ready,start,slot,m,bound=True)
            swapped=select(table,cut,ready,start,1-slot,m,bound=True)
            other=select(table,cut,ready,start,slot,1-m,bound=True)
            unbound=primary if primary==swapped else 6
            methodless=primary if primary==other else 6
            selected=(values[slot],values[slot+2],primary,unbound,swapped,
                      methodless,select(immediate[2][4:],immediate[0],immediate[1],
                                        start,slot,m,bound=True))
            check(primary==values[4+2*slot+m])
            hits[k]={}
            for name,code in zip(RULES,selected,strict=True):
                hits[k][name]=add(cells[f'{name}/{profile}/{target}'],code,target)
                add(totals[name],code,target)
                add(perrun[f'{name}/{i}'],code,target)
                add(stages[f'{name}/{target}/{family}'],code,target)
                if actor=='legit' and labels[k][1]!=0:
                    add(stages[f'{name}/routine_active'],code,target)
                if actor=='agent' and target==5:
                    add(stages[f'{name}/q5/{profile}/{family}'],code,target)
                if name in RULES[:3] and code!=6:
                    value=z[{'baseline':slot,'history':2+slot,'admission':4+2*slot+m}[name]]
                    for group in ('all',str(target)):
                        b=confidence[name+'/'+group]
                        b['n']+=1
                        b['correct']+=int(code==target)
                        b['sum_1e4']+=value
                        b['squared_1e8']+=(value-10000*int(code==target))**2
        for kind,group in v.matches(r,labels,idx).items():
            for name in RULES:
                pair=pairs[name+'/'+kind]
                pair['n']+=len(group)
                pair['both']+=sum(hits[a][name] and hits[b][name] for a,b in group)
    check(next(raw,None) is None and data[:32]==digest.digest())
    check(info['cuts']==N[part][0]*N[part][1])
    passed,worse=Counter(),Counter()
    for key,x in cells.items():
        name,g=key.split('/',1)
        check(x['n']==x['ok']+x['wrong']+x['unknown'])
        old=cells['baseline/'+g]
        passed[name]+=int(enough(x))
        worse[name]+=int(x['ok']<old['ok'] or x['wrong']>old['wrong'])
    check(all(totals[k]['n']==info['known'] for k in RULES))
    check(len(cells)==len(RULES)*(18 if part=='r06' else 6))
    out=dict(info=info,passed=passed,worse=worse,cells=cells,totals=totals,stages=stages,
             pairs=pairs,confidence=confidence,perrun=perrun)
    save(f.with_suffix('.json'),out)
    print(part,mode,dict(passed),dict(stages['admission/5/first']),flush=True)


if __name__=='__main__':
    for part in sys.argv[3:]:
        score(Path(sys.argv[1]),part,sys.argv[2])
