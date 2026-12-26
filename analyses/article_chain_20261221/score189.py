"""Verify the frozen clock log, all independent read results and per-phase gates."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
import capture189 as run
from capture189 import a, c, check, HERE, digest, save, NAMES, LIVE
from score182 import check_results
from score179t import add, absolute, bounds, compare, matching, readings, reference, summary

TIME = '40ffe1f3660edf3b704a8f10ac47878bf8270a9b0f68279fcfd0b0e3917ded23'
CONTROLS = (0,2,4)


def verify_group(rng, seq, arms, items, gen, first, size, issued):
    order = list(range(5))
    rng.shuffle(order)
    check(seq==order and len(arms)==5 and arms[1][2]==arms[3][2])
    for k in order:
        gen += 1
        arm,back,payload,early,results = arms[k]
        head,rows = arm
        check(len(rows)==len(items) and len(payload)==(len(items) if k in LIVE else 0))
        check_results(items,results,gen,first,size)
        first += len(items)
        check(all(t is None or type(t) is int and t%100==0 for t in head))
        check(all(t is None or type(t) is int and t%100==0 for z in rows for t in z[:10]))
        check(head[3]==0)
        if k in LIVE:
            check(type(back) is int and back%100==0)
            check(head[4]<=back<=head[0]<=head[7]<=head[2]<=head[1])
            a.validate(arm,2,payload,back)
            issued[k].update(bytes(payload))
        else:
            check(back is None)
            a.validate(arm,0,(63,)*len(items))
        check(early is None)
    return gen,first


def verified(root):
    check(digest(HERE/'times189.json')==TIME)
    a.c.p.p.provenance(root)
    doc,seals = c.read('times189'),run.forecasts()
    check(doc['forecasts']==run.old.SEAL and doc['pins']==run.pins()
          and doc['seed']==run.SEED and tuple(doc['names'])==NAMES
          and doc['sqlite']==a.SOURCES and doc['dll']==run.LIBRARY and doc['object']==run.old.OBJECT
          and doc['legacy']==run.old.LIBRARY)
    rng,gen,first = Random(run.SEED),5,6
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(rec))
        refs = reference(rec)
        matches = list(matching(refs,False))
        for mode in c.MODES:
            lost = tuple(c.r.losses(len(refs),mode,i))
            expected = run.expected(seals,mode,i)
            for n in a.SIZES:
                tag = f'{mode}/{n}'
                tape = a.c.p.p.unpack(doc['batches'].pop(f'{tag}/{i}'))
                issued = {k:sha256() for k in LIVE}
                for (_,items),(seq,arms) in zip(groups,tape,strict=True):
                    gen,first = verify_group(rng,seq,arms,items,gen,first,n,issued)
                check([issued[k].hexdigest() for k in LIVE]==expected)
                yield i,tag,groups,tape,refs,matches,lost
    check((gen,first)==(5+5120*30,6+6088*30) and not doc['batches'])


def gate(scores,joint,overruns,tag):
    a,b = (tag+'/'+NAMES[k] for k in LIVE)
    old,new = scores[a+'/all'],scores[b+'/all']
    deltas = [scores[b+f'/q{q}']['primary']-scores[a+f'/q{q}']['primary'] for q in range(6)]
    pair_delta = joint[b+'/all']['primary']-joint[a+'/all']['primary']
    harm = {key:new[key]-old[key] for key in ('timely_exclusions','timely_false_quiet')}
    extra = overruns[tag]['gain']
    ok = {}
    for key in ('primary','matched'):
        ok[key] = absolute([scores[b+f'/q{q}'+('' if key=='primary' else '/plain')] for q in range(6)])
    return dict(by_phase=ok,deltas=deltas,pairs=pair_delta,changes=harm,new_overruns=extra,
                accepted=min(deltas)>0 and pair_delta>0 and max(harm.values())<=0 and not extra
                and all(all(v) for v in ok.values()))


def report(root, *, source=verified, time=TIME):
    scores,joint,runs,gaps,overruns,windows,changes = (defaultdict(Counter) for _ in range(7))
    ns=defaultdict(list)
    for i,tag,groups,tape,refs,matches,lost in source(root):
        flags=[]
        for step,((tick,items),(seq,arms)) in enumerate(zip(groups,tape,strict=True)):
            span=groups[step+1][0]-tick if step+1<len(groups) else None
            late={}
            for k,((head,rows),back,payload,_,_) in enumerate(arms):
                name=tag+'/'+NAMES[k]
                issued,decoded,published,_,arrived,returned,closed,ready=head
                if span is not None:
                    check(span>0)
                    late[k]=closed>span
                    gaps[name].update(n=1,overrun=int(late[k]))
                ns[name+'/service'].append(arrived)
                ns[name+'/decoded'].append(decoded)
                ns[name+'/first_step'].append(rows[0][0])
                ns[name+'/first_use'].append(rows[0][7])
                ns[name+'/closed'].append(closed)
                if k in LIVE:
                    ns[name+'/issued'].append(issued)
                    ns[name+'/commit'].append(ready)
                    ns[name+'/before_issue'].append(back)
                    ns[name+'/before_read'].append(rows[0][0]-published)
                    ns[name+'/first_sample'].append(rows[0][2])
            if span is not None:
                compare(overruns[tag],late[1],late[3])
            for j,(index,_,_) in enumerate(items):
                check(index==len(flags))
                q=refs[index][3]
                controls=[arms[k][0][1][j][7] for k in CONTROLS]
                primary,plain,repeat=controls
                flags.append({})
                pos='first' if not j else 'later'
                for k in LIVE:
                    name=tag+'/'+NAMES[k]
                    row=arms[k][0][1][j]
                    mask=arms[k][2][j]
                    side='earlier' if seq.index(k)<seq.index(0) else 'later_arm'
                    visibility='missing' if lost[index] else 'visible'
                    ns[name+'/use_delta/'+pos].append(row[7]-primary)
                    ns[name+'/plain_delta/'+pos].append(row[7]-plain)
                    for suffix,limit,control in (('',primary,0),('/plain',plain,2)):
                        hits,counts=readings(row,q,limit,repeat,mask)
                        flags[-1][k,suffix]=hits
                        w=windows[name+suffix]
                        w.update(bounds(row,limit,repeat))
                        w.update(tie=int(row[1]==row[2]),missing_publication=int(not row[11]),
                                 closed_before_step=int(row[0]>=limit))
                        order=side if control==0 else ('earlier' if seq.index(k)<seq.index(2) else 'later_arm')
                        for label in ('all',f'q{q}',pos,visibility,order):
                            cell=scores[name+'/'+label+suffix]
                            add(cell,hits)
                            cell.update(counts)
                        add(runs[name+'/'+str(i)+suffix],hits)
                for suffix in ('','/plain'):
                    old,new=(flags[-1][k,suffix][1] for k in LIVE)
                    compare(changes[tag+suffix],old,new)
        check(len(flags)==len(refs))
        for q,left,right in matches:
            check(refs[left][3]==0 and refs[right][3]==q)
            for k in LIVE:
                for suffix in ('','/plain'):
                    for label in ('all',f'q{q}'):
                        add(joint[tag+'/'+NAMES[k]+'/'+label+suffix],flags[left][k,suffix],flags[right][k,suffix])
    criteria={}
    for mode in c.MODES:
        for size in a.SIZES:
            tag=f'{mode}/{size}'
            criteria[tag]=gate(scores,joint,overruns,tag)
            for suffix in ('','/plain'):
                for k in LIVE:
                    name=tag+'/'+NAMES[k]
                    check(scores[name+'/all'+suffix]['n']==6088 and joint[name+'/all'+suffix]['n']==328)
                totals=changes[tag+suffix]
                check(totals['gain']-totals['loss']==scores[tag+'/direct/all'+suffix]['primary']
                      -scores[tag+'/bound/all'+suffix]['primary'])
    return dict(reads=182640,time=time,quality=run.old.SEAL,scores=scores,joint=joint,per_run=runs,
                windows=windows,gaps=gaps,changes=changes,overruns=overruns,
                ns={k:summary(v) for k,v in ns.items()},criteria=criteria,
                timing_passed=all(criteria[m+'/256']['accepted'] for m in ('single','bursts')),
                corporate_validation=None)


if __name__=='__main__':
    save('score189',report(Path(sys.argv[1])),sys.argv[2:])
