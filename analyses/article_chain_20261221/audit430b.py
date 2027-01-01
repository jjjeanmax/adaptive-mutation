"""Reconcile trigger records, compare both protocols and reconstruct decisions."""
from collections import Counter, defaultdict
from audit429b import check, truth, reconstruct, LIMIT

RULES = ('packet','local','owner','simple','joined','after429')


def verify_answers(job):
    need,grant,(generation,mask) = job['packet']
    event = job['event']
    check(event.need==need and event.grant==grant and event.revision==generation)
    check(job['receipt']==(generation,mask) and event.receipt in (None,job['receipt']))
    version,copies,local,_,_ = need
    work = {i for i in range(2) if local and local[0]==version and copies[i]<version
            and local[1] & (1<<i)}
    def matches(cells):
        return any(cells & (1<<i) for i in work)
    expected = (None if grant is None else matches(grant[1]),bool(work),bool(mask),
                bool(work and mask),matches(mask))
    ((early,observed,sent,received),) = job['early']
    check(job['issued']<=observed<=sent<=received)
    check(all(a is b for a,b in zip(early,expected,strict=True)))
    ((old,observed,sent,late),) = job['answer']
    check(job['stamp']<=observed<=sent<=late)
    check(all(a is b for a,b in zip(old,reconstruct(event),strict=True)))
    return (*early,old[-1]),(received,)*len(early)+(late,)


def verify_arm(arm, jobs, out, times, case, primary):
    held = arm.startswith('held')
    labels = truth(jobs,out)
    end = max(j['end'] for j in jobs)
    begin = times['begun']
    for j in jobs:
        check(begin<=times['reserved']<=j['issued']<=j['entered']<=j['stamp']
              <=j['opening']<=j['read']<=j['end']<=times['applied']<=times['finished'])
    duration = times['finished']-begin
    costs = Counter(n=1,total_ns=duration,timeout=int(duration>=LIMIT),
                    reserve_ns=times['reserved']-begin,applied_ns=times['applied']-begin,
                    updated_tasks=sum(x[0] for x in labels))
    if case in ('late','late_cancel'):
        start,ack = times['requested'],times['accepted']
        check(end<=start<=ack<=times['finished'] and times['delayed']==held)
        check(ack>=times['applied'] if held else ack<=times['applied'])
        canceled = case=='late_cancel'
        check(all((w,gen,mask)==(i,2,0 if canceled or i==primary else 3)
                  for i,(w,gen,mask) in enumerate(out['final'])) and len(out['final'])==2)
        writers = [w for *_,w in out['log'] if w is not None]
        check(len(writers)==(0 if canceled and not held else 2))
        check(all(w==(primary if held else 1-primary) for w in writers))
        costs.update(request=1,delayed=int(held),ack_ns=ack-start,ack_timeout=int(ack-start>=LIMIT),
                     written_after_cancel=int(canceled and bool(writers)),
                     cells_after_cancel=len(writers) if canceled else 0,
                     transfer_missed=int(not canceled and primary in writers),
                     cells_old_owner=writers.count(primary) if not canceled else 0)
    else:
        check(times['requested'] is None and times['accepted'] is None and not times['delayed'])
    return labels,costs


def score(rows, cases, baseline):
    counts,cost,changed = defaultdict(Counter),defaultdict(Counter),Counter()
    blocks = defaultdict(lambda:defaultdict(Counter))
    seen = defaultdict(dict)
    for block,case,primary,order,apply,arms in rows:
        actual = {}
        for arm,(jobs,out,times) in arms.items():
            labels,fees = verify_arm(arm,jobs,out,times,case,primary)
            actual[arm] = labels
            for tag in ('all',case):
                cost[arm+'/'+tag].update(fees)
            blocks[block][arm+'/timing'].update(fees)
        for arm in ('free','held'):
            jobs,out,times = arms[arm]
            ref,control,_ = arms[arm+'_control']
            check(actual[arm]==actual[arm+'_control'] and out==control)
            check(out['final']==arms['free'][1]['final'])
            observations = []
            for w,(job,base) in enumerate(zip(jobs,ref,strict=True)):
                for key in ('packet','event','values'):
                    check(job[key]==base[key]==arms['free'][0][w][key])
                check(not base['answer'] and not base['early'])
                answers,receipts = verify_answers(job)
                observations.append((job['packet'],job['event'],answers))
                used,dual = actual[arm][w]
                found = {}
                for name,guess,received in zip(RULES,answers,receipts,strict=True):
                    delay = received-job['issued']
                    start = received-job['entered']
                    hit = guess is used
                    wrong = guess is not None and not hit
                    def meets(mark):
                        return (delay<LIMIT and received<job[mark] and delay<base[mark]-base['issued']
                                and start<base[mark]-base['entered'])
                    timely = delay<LIMIT and received<job['opening']
                    strict = meets('opening')
                    read = meets('read')
                    check(not strict or read)
                    found[name] = dict(n=1,applied=int(used),dual=int(used and dual),
                            budget=int(delay<LIMIT),before_start=int(start<0),
                            before=int(received<job['opening']),window=int(strict),
                            correct=int(hit),unknown=int(guess is None),error=int(wrong),
                            fn=int(used and wrong),fp=int(not used and wrong),
                            timely=int(timely and hit),strict=int(strict and hit),
                            strict_error=int(strict and wrong),read_strict=int(read and hit),
                            read_strict_error=int(read and wrong),issued_ns=delay)
                for name,record in found.items():
                    record.update(gain=int(found['joined']['strict']>record['strict']),
                                  loss=int(found['joined']['strict']<record['strict']))
                    for tag in ('all',case):
                        counts[arm+'/'+name+'/'+tag].update(record)
                    blocks[block][arm+'/'+name].update(record)
            check(case not in seen[block,arm])
            seen[block,arm][case] = tuple(observations),actual[arm]
        diff = sum(a!=b for a,b in zip(actual['free'],actual['held']))
        check(diff=={'late':2,'late_cancel':1}.get(case,0))
        changed[case] += diff
    for (_,arm),group in seen.items():
        check(set(group)==set(cases) and group['base']==group['repeat'])
        events,base = group['base']
        for case in ('dual','late','late_cancel'):
            check(events==group[case][0])
        check(sum(x[1]!=y[1] for x,y in zip(base,group['dual'][1]))==1)
        if arm=='held':
            check(group['late'][1]==group['late_cancel'][1]==base)
    repeats = len(blocks)
    for case in (*cases,'all'):
        for field in ('n','applied','dual','correct','unknown','error','fp','fn'):
            check(counts['free/after429/'+case][field]*24==
                  baseline['counts']['joined/'+case][field]*repeats)
    for arm in ('free','held'):
        for name in RULES:
            row = counts[arm+'/'+name+'/all']
            check(row['n']==2*len(rows)==row['correct']+row['unknown']+row['error'])
            check(row['gain']-row['loss']==counts[arm+'/joined/all']['strict']-row['strict'])
    return dict(counts=counts,cost=cost,changed=changed,by_block=[blocks[b] for b in sorted(blocks)],
                veto=any(cost[a+'/all']['written_after_cancel']>0 for a in ('held','held_control')))
