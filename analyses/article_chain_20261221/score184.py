"""Verify the frozen clock log, all independent read results and per-phase gates."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
import capture184 as run
from capture184 import a, c, check, HERE, digest, save, NAMES, LIVE
from score182 import check_results, change
from score179t import add, absolute, bounds, compare, matching, readings, reference, summary

TIME = 'a0a554020f1c317e11a2ad244d643a0d1f1370c4f125cf00a7fceacd293e5854'
PAIRS = ((1,2),(1,3),(2,3))
CONTROLS = {1:(0,5), 2:(4,6), 3:(4,6)}


def deadlines(arms, j, k):
    return tuple(arms[c][0][1][j][7] for c in CONTROLS[k])


def jitter(row, first, second):
    # Both times measured relative to their own comparable input opening.
    return min(first,second) <= row[1] and row[7] <= max(first,second)


def verify_group(rng, seq, arms, items, gen, first, size, issued):
    order = list(range(7))
    rng.shuffle(order)
    check(seq==order and len(arms)==7 and all(arms[k][2]==arms[1][2] for k in LIVE))
    for k in order:
        gen += 1
        arm,back,payload,early,results = arms[k]
        head,rows = arm
        check(len(rows)==len(items) and len(payload)==(len(items) if k in LIVE else 0))
        check_results(items,results,gen,first,size)
        first += len(items)
        check(all(t is None or type(t) is int and t%100==0 for t in head))
        check(all(t is None or type(t) is int and t%100==0 for z in rows for t in z[:10]))
        if k in LIVE:
            check(type(back) is int and back%100==0)
            a.validate(arm,2,payload,back)
            issued[k].update(bytes(payload))
        else:
            check(back is None)
            a.validate(arm,0,(63,)*len(items))
        check(early is None)
    return gen,first


def verified(root):
    check(digest(HERE/'times184.json')==TIME)
    a.c.p.p.provenance(root)
    doc,seals = c.read('times184'),run.frozen()
    check(doc['forecasts']==run.PARENTS and doc['pins']==run.pins()
          and doc['seed']==run.SEED and tuple(doc['names'])==NAMES
          and doc['sqlite']==a.SOURCES and doc['dll']==run.LIBRARY and doc['native']==run.prev.NATIVE)
    rng,gen,first = Random(run.SEED),4,5
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(rec))
        refs = reference(rec)
        matches = list(matching(refs,False))
        for mode in c.MODES:
            lost = tuple(c.r.losses(len(refs),mode,i))
            expected = run.targets(seals,i,mode,sum(lost))
            for n in a.SIZES:
                tag = f'{mode}/{n}'
                tape = a.c.p.p.unpack(doc['batches'].pop(f'{tag}/{i}'))
                issued = {k:sha256() for k in LIVE}
                for (_,items),(seq,arms) in zip(groups,tape,strict=True):
                    gen,first = verify_group(rng,seq,arms,items,gen,first,n,issued)
                check([issued[k].hexdigest() for k in LIVE]==expected)
                yield i,tag,groups,tape,refs,matches,lost
    check((gen,first)==(4+5120*42,5+6088*42) and not doc['batches'])


def gates(scores,joint,overruns):
    decisions = {}
    for mode in c.MODES:
        for size in a.SIZES:
            tag = f'{mode}/{size}/'
            passes = {}
            for k in LIVE:
                name = tag+NAMES[k]
                passes[k] = absolute([scores[name+'/q'+str(q)] for q in range(6)])
                check(scores[name+'/all']['n']==6088 and joint[name+'/all']['n']==328)
            for x,y in PAIRS:
                left,right = tag+NAMES[x],tag+NAMES[y]
                prefix = left+'-'+NAMES[y]
                gains = [scores[right+f'/q{q}']['primary']-scores[left+f'/q{q}']['primary']
                         for q in range(6)]
                harm = {f:scores[right+'/all'][f]-scores[left+'/all'][f]
                        for f in ('timely_false_quiet','timely_exclusions')}
                pairs = joint[right+'/all']['primary']-joint[left+'/all']['primary']
                extra = overruns[prefix]['gain']
                passed = all(passes[y]) and min(gains)>0 and pairs>0 and max(harm.values())<=0 and not extra
                decisions[prefix] = dict(by_phase=passes[y],delta=gains,pairs=pairs,harm=harm,
                                         new_overruns=extra,passed=passed)
    return decisions

def report(root):
    scores,joint,runs,changes,windows,gaps,common,extra,common_joint = (defaultdict(Counter) for _ in range(9))
    times = defaultdict(list)
    for i,tag,groups,tape,refs,matches,lost in verified(root):
        flags,paired = [],[]
        for step,((tick,items),(seq,arms)) in enumerate(zip(groups,tape,strict=True)):
            span = groups[step+1][0]-tick if step+1<len(groups) else None
            late = {}
            for k,((head,rows),back,payload,provisional,results) in enumerate(arms):
                name = tag+'/'+NAMES[k]
                issued,decoded,published,sent,arrival,before,closed,ready = head
                values = dict(service=arrival,parsed=decoded,decode=decoded-arrival,cycle=closed)
                if k in LIVE:
                    values.update(issued=issued,compute=issued-back,commit=ready,
                                  returned=published,finish=closed-before)
                for key,v in values.items():
                    times[name+'/'+key].append(v)
                if span is not None:
                    check(span>0)
                    late[k] = closed>span
                    gaps[name].update(n=1,overrun=int(late[k]))
            if span is not None:
                for x,y in PAIRS:
                    compare(extra[tag+'/'+NAMES[x]+'-'+NAMES[y]],late[x],late[y])
            for j,(index,_,_) in enumerate(items):
                check(index==len(flags))
                q = refs[index][3]
                initial,repeat = deadlines(arms,j,1)
                paired.append({})
                state = {}
                flags.append({})
                pos = 'first' if not j else 'later'
                gap = 'missing' if lost[index] else 'visible'
                for k,((head,rows),back,payload,provisional,_) in enumerate(arms):
                    name = tag+'/'+NAMES[k]
                    row = rows[j]
                    times[name+'/use/'+pos].append(row[7])
                    times[name+'/use_difference/'+pos].append(row[7]-initial)
                    if k not in LIVE:
                        continue
                    first,second = deadlines(arms,j,k)
                    mask = payload[j]
                    times[name+'/use_matched/'+pos].append(row[7]-first)
                    times[name+'/lead/'+pos].append(first-row[2])
                    times[name+'/receipt/'+pos].append(row[2]-row[1])
                    common_hit,reference_counts = readings(row,q,initial,repeat,mask)
                    paired[-1][k] = common_hit
                    for part in ('all',f'q{q}'):
                        common_cell = common[name+'/'+part]
                        add(common_cell,common_hit)
                        common_cell.update(reference_counts)
                    hits,counters = readings(row,q,first,second,mask)
                    window = windows[name]
                    window.update(bounds(row,first,second))
                    window.update(spanned=int(jitter(row,first,second)),
                                  difference_larger=int(abs(first-second)>=row[7]-row[1]),
                                  changed_by_control=int(hits[1]!=hits[2]),
                                  tie=int(row[1]==row[2]),missing_publication=int(not row[11]),
                                  committed_after_entry=int(head[7]>row[1]))
                    state[k] = (mask,mask==1<<q,hits[1])
                    flags[-1][k] = hits
                    side = 'earlier' if seq.index(k)<seq.index(0) else 'later_arm'
                    for label in ('all',f'q{q}',pos,gap,side):
                        cell = scores[name+'/'+label]
                        add(cell,hits)
                        cell.update(counters)
                    add(runs[name+'/'+str(i)],hits)
                for x,y in PAIRS:
                    for part in ('all',f'q{q}'):
                        change(changes[tag+'/'+NAMES[x]+'-'+NAMES[y]+'/'+part],state[x],state[y])
        check(len(flags)==len(refs))
        for q,left,right in matches:
            check(refs[left][3]==0 and refs[right][3]==q)
            for k in LIVE:
                for label in ('all',f'q{q}'):
                    name = tag+'/'+NAMES[k]+'/'+label
                    add(joint[name],flags[left][k],flags[right][k])
                    add(common_joint[name],paired[left][k],paired[right][k])
    criteria = gates(scores,joint,extra)
    passed = {NAMES[y]:all(criteria[f'{mode}/256/{NAMES[x]}-{NAMES[y]}']['passed']
                          for mode in ('single','bursts') for x,k in PAIRS if k==y) for y in (2,3)}
    for tag in windows:
        check(windows[tag]['n']==6088)
        check(scores[tag+'/all']['live']==common[tag+'/all']['live'])
        if tag.endswith('/restored'):
            check(common[tag+'/all']==scores[tag+'/all'] and joint[tag+'/all']==common_joint[tag+'/all'])
    for _,v in changes.items():
        check(not v['gain_changed'] and not v['loss_changed'])
        check(v['gain']==v['gain_same']+v['gain_changed'] and
              v['loss']==v['loss_same']+v['loss_changed'])
    return dict(n=255696,time=TIME,quality=run.PARENTS,scores=scores,joint=joint,per_run=runs,
                windows=windows,gaps=gaps,common=common,common_joint=common_joint,changes=changes,overruns=extra,
                ns={k:summary(v) for k,v in times.items()},criteria=criteria,
                timing_passed=passed,corporate_validation=None)


if __name__=='__main__':
    save('score184',report(Path(sys.argv[1])),sys.argv[2:])
