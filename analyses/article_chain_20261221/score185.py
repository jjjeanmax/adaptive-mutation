"""Verify the frozen clock log, all independent read results and per-phase gates."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
import capture185 as run
from capture185 import a, c, check, HERE, digest, save, NAMES, LIVE
from score182 import check_results, change
from score179t import add, absolute, bounds, compare, matching, readings, reference, summary

TIME = 'bda3887b6d7ae7448bb0df35b2027c416bb64a44bcbfe87afd1255c585400ab5'
PAIRS = ((1,2),(1,3),(2,3))


def verify_group(rng, seq, arms, items, gen, first, size, issued):
    order = list(range(5))
    rng.shuffle(order)
    check(seq==order and len(arms)==5 and arms[1][2]==arms[2][2])
    check(all(old==new or (old,new)==(1,63)
              for old,new in zip(arms[2][2],arms[3][2],strict=True)))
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
    check(digest(HERE/'times185.json')==TIME)
    a.c.p.p.provenance(root)
    doc,seals = c.read('times185'),run.forecasts()
    check(doc['forecasts']==run.SEAL and doc['pins']==run.pins()
          and doc['seed']==run.SEED and tuple(doc['names'])==NAMES
          and doc['sqlite']==a.SOURCES and doc['dll']==run.LIBRARY and doc['object']==run.OBJECT)
    rng,gen,first = Random(run.SEED),4,5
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
    check((gen,first)==(4+5120*30,5+6088*30) and not doc['batches'])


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
    scores,joint,runs,changes,windows,gaps,revisions,extra = (defaultdict(Counter) for _ in range(8))
    times = defaultdict(list)
    identical = defaultdict(Counter)
    for i,tag,groups,tape,refs,matches,lost in verified(root):
        flags = []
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
                first,second = (arms[k][0][1][j][7] for k in (0,4))
                state = {}
                t0,t4 = (arms[k][0][1][j][0] for k in (0,4))
                early,late_control = (int(t0>=second),int(t4>=first))
                if seq.index(4)<seq.index(0):
                    early,late_control = late_control,early
                for part in ('all',str(i)):
                    identical[tag+'/'+part].update(n=1,control_closed=int(t0>=second),
                        repeat_closed=int(t4>=first),earlier_closed=early,later_closed=late_control)
                times[tag+'/controls/absolute'].append(abs(first-second))
                flags.append({})
                pos = 'first' if not j else 'later'
                gap = 'missing' if lost[index] else 'visible'
                for k,((head,rows),back,payload,provisional,_) in enumerate(arms):
                    name = tag+'/'+NAMES[k]
                    row = rows[j]
                    times[name+'/use/'+pos].append(row[7])
                    times[name+'/use_difference/all'].append(row[7]-first)
                    times[name+'/use_difference/'+pos].append(row[7]-first)
                    if k not in LIVE:
                        continue
                    mask = payload[j]
                    hits,counters = readings(row,q,first,second,mask)
                    window = windows[name]
                    window.update(bounds(row,first,second))
                    window.update(tie=int(row[1]==row[2]),missing_publication=int(not row[11]),
                                  committed_after_entry=int(head[7]>row[1]))
                    state[k] = (mask,mask==1<<q,hits[1])
                    flags[-1][k] = hits
                    side = 'earlier' if seq.index(k)<seq.index(0) else 'later_arm'
                    for label in ('all',f'q{q}',pos,gap,side):
                        cell = scores[name+'/'+label]
                        add(cell,hits)
                        cell.update(counters)
                    add(runs[name+'/'+str(i)],hits)
                    if k==3:
                        base = arms[2][2][j]
                        raw_time = bounds(arms[2][0][1][j],first,second)['delivered']
                        now = counters['delivered']
                        wrong = base!=mask and q!=0
                        right = base!=mask and q==0
                        excluded = base==mask and not mask & (1<<q)
                        revisions[name].update(
                            widened_false=int(wrong),widened_true=int(right),
                            suppressed_on_time=int(wrong and raw_time),
                            lost_on_time=int(right and raw_time),
                            new_timely_exclusion=int(excluded and not raw_time and now),
                            old_exclusion_late=int(excluded and raw_time and not now),
                            new_timely_false_quiet=int(excluded and mask==1 and not raw_time and now),
                            old_false_quiet_late=int(excluded and mask==1 and raw_time and not now))
                for x,y in PAIRS:
                    for part in ('all',f'q{q}'):
                        change(changes[tag+'/'+NAMES[x]+'-'+NAMES[y]+'/'+part],state[x],state[y])
        check(len(flags)==len(refs))
        for q,left,right in matches:
            check(refs[left][3]==0 and refs[right][3]==q)
            for k in LIVE:
                for label in ('all',f'q{q}'):
                    add(joint[tag+'/'+NAMES[k]+'/'+label],flags[left][k],flags[right][k])
    for name,v in revisions.items():
        raw = scores[name.rsplit('/',1)[0]+'/bound/all']
        now = scores[name+'/all']
        check(raw['issue_right']-now['issue_right']==v['widened_true'])
        check(raw['issue_false_quiet']-now['issue_false_quiet']==v['widened_false'])
        for key in ('exclusion','false_quiet'):
            field = 'timely_exclusions' if key=='exclusion' else 'timely_false_quiet'
            check(now[field]-raw[field]==v['new_timely_'+key]-v['old_'+key+'_late']
                  - v['suppressed_on_time'])
    criteria = gates(scores,joint,extra)
    passed = {NAMES[y]:all(criteria[f'{mode}/256/{NAMES[x]}-{NAMES[y]}']['passed']
                          for mode in ('single','bursts') for x in range(1,y)) for y in (2,3)}
    for _,v in changes.items():
        check(v['gain']==v['gain_same']+v['gain_changed'] and
              v['loss']==v['loss_same']+v['loss_changed'])
    return dict(n=182640,time=TIME,quality=run.SEAL,scores=scores,joint=joint,per_run=runs,
                windows=windows,gaps=gaps,revisions=revisions,changes=changes,overruns=extra,
                ns={k:summary(v) for k,v in times.items()},criteria=criteria,
                timing_passed=passed,controls=identical,corporate_validation=None)


if __name__=='__main__':
    save('score185',report(Path(sys.argv[1])),sys.argv[2:])
