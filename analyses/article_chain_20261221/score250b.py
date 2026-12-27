"""Audit of the paired experiment with 12 control deadlines and group rank."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys

import live250b as x
import score250 as p
from score250 import s, HERE, check, MODES, SIZES, GAP, digest, read, median2, groups
from position250 import identify

OUT = HERE/'score250b.json'
PIN = HERE/'records250b.sha256'


def sealed():
    check(digest(x.OUT)==PIN.read_text(encoding='ascii').strip())
    data = read(x.OUT)
    check(x.pins()==data['pins']==json.loads(x.LOCK.read_bytes()))
    check(data['original_delivery'] is data['corporate'] is None)
    check(len(data['records'])==384 and len(data['optimized'])==192)
    delta = data['clock']['delta_ns']
    check(sum(n for k,n in delta)==20000 and all(k>=0 and n>0 for k,n in delta))
    return data


def ranks(trace,reverse):
    return [identify(len(rows),j,reverse) for _,_,rows in trace for j in range(len(rows))]


def prior_limits(older,old,recent,name,design,ref,rev,size):
    times = p.historical(older,old,name,design,ref,rev,size)
    for arm in ('plain','split','group'):
        action = 'scoped' if arm=='group' else arm
        previous = s.clock_rows(recent[name+arm],action,design,rev,size)
        if arm=='group':
            check(all(a[1][:5]==b[1][:5] for a,b in zip(previous,ref,strict=True)))
        else:
            times = [min(t,row[8]) for t,(_,row) in zip(times,previous,strict=True)]
    return times


def summarize(flat,times,refs,order):
    table = defaultdict(Counter)
    for j,(deadline,ref,seat) in enumerate(zip(times,refs,order,strict=True)):
        local = min(flat[a][j][1][8] for a in ('plain','split'))
        threshold = min(local,deadline)
        bit = 1<<ref[3]
        a,b = (flat[k][j] for k in ('group','prepared'))
        check(a[1][:5]==b[1][:5])
        def outcomes(pair):
            sent,z = pair
            own = z[10] and z[11]==bit and 0<sent<z[8] and z[9]<GAP
            verified = sent<z[7]<z[8]<z[9]
            return (own,own and sent<local,own and sent<threshold,
                    own and verified and z[7]<local,own and verified and z[7]<threshold)
        strata = ['all',seat]
        if seat in ('2/1','3/1'):
            strata.append('head')
        for metric,left,right in zip(('own','local','strict','local_check','confirmed'),
                                      outcomes(a),outcomes(b),strict=True):
            for part in strata:
                table[part+'_'+metric].update(n=1,gain=int(right and not left),
                        loss=int(left and not right),both=int(left and right),
                        group=int(left),prepared=int(right))
    return table


def grade(tag,flat,times,refs,pairs,first,heads,pooled,clocks):
    # Reuse the frozen clock rules with a name mapping, never with new thresholds.
    temp = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(list))
    arms = dict(flat,previous=flat['group'],whole=flat['group'],group=flat['prepared'])
    stats = p.grade(tag,arms,times,refs,pairs,first,heads,temp,delays)
    out = {}
    for key,name in (('previous','group'),('group','prepared')):
        out[name] = stats[key]
        for field,row in out[name].items():
            pooled[tag+'/'+name][field].update(row)
        for field,d in delays[tag+'/'+key].items():
            clocks[tag+'/'+name][field].extend(d)
    return out


def audit(root):
    data = sealed()
    records = data.pop('records')
    counts = data.pop('optimized')
    recent = p.sealed()['records']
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
                    check(counts.pop(name+'prepared')==n)
                    check(type(n) is int and 0<=n<=len(design))
                    fast[tag].update(n=len(design),optimized=n)
                    order = ranks(records[name+'prepared'][0],rev)
                    flat = {arm:s.clock_rows(records.pop(name+arm),
                                   'scoped' if arm in x.ARMS[2:] else arm,design,rev,size)
                            for arm in x.ARMS}
                    prev = prior_limits(older,old,recent,name,design,flat['group'],rev,size)
                    runs[name[:-1]] = grade(tag,flat,prev,refs,pairs,first,heads,pooled,clocks)
                    for key,v in summarize(flat,prev,refs,order).items():
                        changes[tag][key].update(v)
    check(not counts and not records and len(pooled)==16 and len(runs)==96)
    for k,row in pooled.items():
        check(row['all']['n']==6088 and row['pairs']['n']==524 and
              row['changes']['n']==108 and row['full']['n']==4)
        check(row['all']['issued']==(5609 if 'clean' in k else 5465))
    for tag,stats in changes.items():
        check(fast[tag]['n']==5120)
        for k in ('own','local','strict','local_check','confirmed'):
            check(stats['head_'+k]['n']==917 and stats['all_'+k]['n']==6088)
            for name in ('group','prepared'):
                check(stats['all_'+k][name]==pooled[tag+'/'+name]['all'][k])
                check(sum(stats[t+'_'+k][name] for t in ('2/1','3/1'))==stats['head_'+k][name])
    return dict(records=digest(x.OUT),metadata=data,fast=fast,paired=changes,
          timing=pooled,runs=runs,prior=[digest(s.x.u.OUT),digest(s.x.OUT),digest(p.x.OUT)],
          median2_ns={a:{k:median2(v) for k,v in d.items()} for a,d in clocks.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(s.s.r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
