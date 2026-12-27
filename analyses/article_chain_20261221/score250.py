"""Audit of the frozen intake comparison. Position clocks are never pooled as incidents."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import live250 as x
import score249 as s
from score243f import passes, median2
from live249 import HERE, check, MODES, SIZES, GAP, digest
from live248 import read
from score199 import groups

OUT = HERE/'score250.json'
PIN = HERE/'records250.sha256'


def sealed():
    check(digest(x.OUT)==PIN.read_text(encoding='ascii').strip())
    data = read(x.OUT)
    check(x.pins()==data['pins']==json.loads(x.LOCK.read_bytes()))
    check(data['original_delivery'] is data['corporate'] is None)
    check(len(data['records'])==480 and len(data['optimized'])==96)
    delta = data['clock']['delta_ns']
    check(sum(n for k,n in delta)==20000 and all(k>=0 and n>0 for k,n in delta))
    return data


def historical(older,past,key,design,ref,rev,size):
    times = s.historical(older,key,[[j for j,_ in g] for g in design])
    for arm in ('plain','split','scoped'):
        flat = s.clock_rows(past[key+arm],arm,design,rev,size)
        if arm=='scoped':
            check(all(a[1][:5]==b[1][:5] for a,b in zip(flat,ref,strict=True)))
        else:
            times = [min(t,row[8]) for t,(_,row) in zip(times,flat,strict=True)]
    return times


def contrasts(flat,past,refs):
    table = defaultdict(Counter)
    for j,(prior,ref) in enumerate(zip(past,refs,strict=True)):
        local = min(flat[m][j][1][8] for m in ('plain','split'))
        bit = 1<<ref[3]
        for c,d in (('previous','whole'),('whole','group'),('previous','group')):
            a,b = (flat[k][j] for k in (c,d))
            check(a[1][:5]==b[1][:5])
            def outcomes(pair):
                sent,z = pair
                own = z[10] and z[11]==bit and 0<sent<z[8] and z[9]<GAP
                strict = sent<z[7]<z[8]<z[9]
                return (own and sent<local, own and sent<min(prior,local),
                        own and strict and z[7]<local, own and strict and z[7]<min(prior,local))
            for metric,left,right in zip(('local','strict','local_check','confirmed'),
                                         outcomes(a),outcomes(b),strict=True):
                table[c+'_'+d+'_'+metric].update(n=1,gain=int(right and not left),
                        loss=int(left and not right),both=int(left and right))
    return table


def grade(key,flat,past,refs,pairs,first,heads,pooled,intervals):
    result = {}
    for arm in x.ARMS[2:]:
        stats = defaultdict(Counter)
        ok = []
        tag = key+'/'+arm
        for j,(ref,prior) in enumerate(zip(refs,past,strict=True)):
            sent,row = flat[arm][j]
            _,a,_,_,_,begin,ready,checked,use,done,hold,mask,_,_ = row
            local = min(flat[m][j][1][8] for m in ('plain','split'))
            limit = min(prior,local)
            check(limit>0)
            q = ref[3]
            bit = 1<<q
            own = hold and mask==bit and 0<sent<use and done<GAP
            applied = own and sent<checked<use<done
            timely = dict(issued=a==bit,excluded=not a&bit,
                used_excluded=not mask&bit,ambiguous=mask.bit_count()!=1,
                own=own, local=own and sent<local, strict=own and sent<limit,
                confirmed=applied and checked<limit, completed=applied and done<limit,
                local_check=applied and checked<local, tied=checked==use,
                expired=not hold)
            ok.append(timely)
            tags = ['all',f'q{q}']
            if not (sent<limit):
                tags.append('late_receipt')
            if j in first:
                tags.extend(('first',f'first_q{q}'))
            for field in tags:
                stats[field].update(n=1,**{k:int(v) for k,v in timely.items()})
            for name,value in dict(receipt=sent,check=checked,usage=use,
                        extra=use-flat['plain'][j][1][8],before=begin,work=ready-begin,ready=ready,limit=limit,
                        local_limit=local,finish=done).items():
                intervals[tag][name].append(value)
        for q,a,b,_ in pairs:
            for field in ('pairs','pair_0'+str(q)):
                stats[field].update(n=1,**{k:int(ok[a][k] and ok[b][k])
                    for k in ('issued','local','strict','local_check','confirmed')})
        for q,positions in heads:
            check(all(refs[j][3]==q for j in positions))
            stats['changes'].update(n=1,observed=int(bool(positions)),
                **{k:int(bool(positions) and all(ok[j][k] for j in positions))
                   for k in ('issued','local','strict','local_check','confirmed')})
        if all('q'+str(k) in stats for k in range(6)):
            tests = [stats['q'+str(k)] for k in range(6)]
            stats['full'].update(n=1,**{f:int(passes([dict(c,strict=c[f]) for c in tests]))
                     for f in ('issued','local','strict','local_check','confirmed','completed')})
        result[arm] = stats
        for k,v in stats.items():
            pooled[tag][k].update(v)
    return result


def audit(root):
    data = sealed()
    records = data.pop('records')
    counts = data.pop('optimized')
    old = s.sealed()['records']
    older = s.s.load()['records']
    saved = s.s.r.previous.load()
    s.s.r.old.edge.order.provenance(root)
    clocks = defaultdict(lambda:defaultdict(list))
    pooled = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(Counter))
    fast = defaultdict(Counter)
    runs = {}
    for i,rec in enumerate(s.x.u.h.old.h.f.m.source(root)):
        refs = s.s.r.old.reference(rec)
        pairs,first = groups(refs)
        for mode in MODES:
            seats,batches = s.x.u.h.inputs(rec,i,mode)
            raw,tags = map(s.x.u.h.old.unpack,saved['records'][f'{mode}/control/{i}'])
            frozen = s.s.r.old.decode(raw)
            check(len(refs)==len(frozen)==len(tags))
            design = s.expected(batches,frozen)
            pause = {j for j,t in enumerate(tags) if s.x.u.h.old.TAGS[t] in s.s.r.PAUSE}
            _,heads,_ = s.s.r.transition_sets(rec,refs,pause)
            for rev in range(2):
                for size in SIZES:
                    tag = f'{mode}/{rev}/{size}'
                    name = f'{i}/{tag}/'
                    n = counts.pop(name+'group')
                    check(type(n) is int and 0<=n<=len(design))
                    fast[tag].update(n=len(design),optimized=n)
                    flat = {arm:s.clock_rows(records.pop(name+arm),
                                   'scoped' if arm in x.ARMS[2:] else arm,design,rev,size)
                            for arm in x.ARMS}
                    prev = historical(older,old,name,design,flat['group'],rev,size)
                    runs[name[:-1]] = grade(tag,flat,prev,refs,pairs,first,heads,pooled,clocks)
                    for key,v in contrasts(flat,prev,refs).items():
                        changes[tag][key].update(v)
    check(not counts and not records and len(pooled)==24 and len(runs)==96)
    for k,row in pooled.items():
        check(row['all']['n']==6088 and row['pairs']['n']==524 and
              row['changes']['n']==108 and row['full']['n']==4)
        check(row['all']['issued']==(5609 if 'clean' in k else 5465))
    for tag,stats in changes.items():
        check(fast[tag]['n']==5120)
        for key,z in stats.items():
            first,second,metric = key.split('_',2)
            check(z['n']==6088 and z['gain']+z['both']==pooled[tag+'/'+second]['all'][metric]
                and z['loss']+z['both']==pooled[tag+'/'+first]['all'][metric])
    return dict(records=digest(x.OUT),metadata=data,fast=fast,paired=changes,
          timing=pooled,runs=runs,prior=[digest(s.x.u.OUT),digest(s.x.OUT)],
          median2_ns={a:{k:median2(v) for k,v in d.items()} for a,d in clocks.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(s.s.r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
