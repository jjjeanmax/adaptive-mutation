"""Join the sealed records with two reference conventions, keeping both distinct."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys
import running146 as exp
import reference_order146 as audit
from score143 import p, ref, digest, read, save, check, HERE, clock_summary
from phase_request_duration import widen, extend, LIMIT

PIN = 'be13105adff2d45c98edf1ce69baccc7927b20173fbba70e71eabde08976cbef'
FIELDS = ('baseline','checked','cautious','conditional','expanded')
LIMITS = [1985111060,1704883532,1809321940,1853135059,1781382878]
SCALES = ('half','recorded','offset','double')


def durations(rows,scale):
    log = {}
    for tick,items in exp.f.groupby(rows,lambda row:row[0]):
        at = {'half':tick//2,'double':2*tick,'offset':tick+10**13,'recorded':tick}[scale]
        group = list(items)
        for _,(_,sid,_,method),_ in group:
            yield at-extend(log.get(sid),method,at).start
        for _,(_,sid,_,method),(new,_) in group:
            log[new] = extend(log.pop(sid,None),method,at)


def flags(t):
    check(len(t)==9 and all(type(x) is int and x>=0 for x in t))
    first,cost,pre,send,read_at,ready,accept,done,closed = t
    check(first in (0,1) and cost>0 and send<=done<=closed and read_at<=ready<=accept)
    within = 0<accept<min(LIMIT,done)
    return within,within and pre+accept<cost


def count(c,mask,phase,eligible=(False,False)):
    check(type(mask) is int and 0<mask<64)
    good = mask==1<<phase
    c['n'] += 1
    c['right'] += int(good)
    c['excluded'] += int(not mask & (1<<phase))
    c['ambiguous'] += int(mask.bit_count()>1)
    c['incorrect_single'] += int(not good and mask.bit_count()==1)
    for name,val in zip(('before_end','strict'),eligible,strict=True):
        c[name] += int(good and val)
        c[name+'_eligible'] += int(val)


def compare(c,old,new,phase):
    check(old&new==old)
    c['n'] += 1
    c['changed'] += int(old!=new)
    c['saved'] += int(not old & (1<<phase) and bool(new & (1<<phase)))
    c['lost'] += int(old==1<<phase and new!=old)


def score(root):
    audit.provenance(root)
    check(digest(HERE/'times146.json')==PIN and digest(HERE/'times144.json')==audit.PIN)
    data = read(exp.NAME)
    check(data['pins']==exp.pins() and data['limits']==LIMITS and data['seed']==exp.SEED)
    prev = read('times144')['batches']
    groups,runs,pairs,comparisons,drift,stats = [defaultdict(Counter) for _ in range(6)]
    costs = defaultdict(lambda:defaultdict(list))
    rng = Random(exp.SEED)
    for i,run in enumerate(p.m.source(root)):
        refs,tags = ref.reference(run),audit.ordering(run)
        rows = p.m.incoming(run)
        ages = {name:list(durations(rows,name)) for name in SCALES}
        check(ages['offset']==ages['recorded'])
        for mode in exp.MODES:
            prior = p.unpack(prev[f'256/{mode}/{i}'][1])
            for n in exp.sizes(mode):
                name = f'{n}/{mode}'
                answers,times,updates = map(p.unpack,data['batches'].pop(f'{name}/{i}'))
                check(len(updates)==len({r[0] for r in rows}))
                records = []
                spans = costs[name]
                for a,b in updates:
                    check(type(a) is type(b) is int and min(a,b)>=0)
                    spans['update_old'].append(a)
                    spans['update_new'].append(b)
                for j,(x,tag,m,tm,old) in enumerate(zip(refs,tags,answers,times,prior,strict=True)):
                    check(len(m)==5 and m[0]==m[1]==old[1] and m[3]==old[3])
                    first,left,right = tm
                    check(first==rng.randrange(2))
                    for k in (first,1-first):
                        check(tm[1+k][0]==rng.randrange(2))
                    check(m[2]==widen(m[1],ages['recorded'][j],LIMITS))
                    check(m[4]==widen(m[3],ages['recorded'][j],LIMITS))
                    outcomes = flags(left),flags(right)
                    records.append(outcomes)
                    for a,t in zip(('old','new'),(left,right)):
                        for label,value in zip(('raw','pre','send','read','ready','accept','done','closed'),
                                              t[1:],strict=True):
                            spans[a+'_'+label].append(value)
                        spans[a+'_handler'].append(t[2]+t[6])
                    c = stats[name]
                    c['n'] += 1
                    c['accepted_before_service_returns_from_signal'] += int(right[6]<right[3])
                    c['late_start'] += int(right[4]>=right[7])
                    c['late'] += int(right[6]>=right[7])
                    c['timeout'] += int(right[6]>=LIMIT)
                    for view,q in (('primary',x[3]),('ordered',x[4] if tag=='before' else x[3])):
                        path = f'{name}/{view}'
                        for k,field in enumerate(FIELDS):
                            for part in ('all',f'q{q}'):
                                count(groups[f'{path}/{field}/{part}'],m[k],q,outcomes[int(k!=0)])
                            count(runs[f'{path}/{field}/{i}'],m[k],q,outcomes[int(k!=0)])
                        for k in (1,3):
                            for part in ('all',f'q{q}'):
                                compare(comparisons[f'{path}/{FIELDS[k+1]}/{part}'],m[k],m[k+1],q)
                            if n==256:
                                for scale in SCALES:
                                    shifted = widen(m[k],ages[scale][j],LIMITS)
                                    for part in ('all',f'q{q}'):
                                        count(drift[f'{path}/{FIELDS[k+1]}/{scale}/{part}'],shifted,q)
                for q,l,r in ref.matching(refs,False):
                    for k,field in enumerate(FIELDS):
                        left,right = answers[l][k],answers[r][k]
                        for part in ('all',f'q{q}'):
                            c = pairs[f'{name}/{field}/{part}']
                            c['n'] += 1
                            good = left==1 and right==(1<<q)
                            c['right'] += int(good)
                            c['strict'] += int(good and records[l][int(k!=0)][1]
                                               and records[r][int(k!=0)][1])
                            c['excluded'] += int(not left&1 or not right&(1<<q))
    check(not data['batches'] and sum(c['n'] for c in stats.values())==36528)
    for table in (drift,groups):
        for c in table.values():
            c['logical'] = 5*c['right']>=4*c['n'] and 20*c['excluded']<=c['n']
            if table is groups:
                c['passed'] = 5*c['strict']>=4*c['n'] and 20*c['excluded']<=c['n']
            else:
                for k in ('strict','before_end','strict_eligible','before_end_eligible'):
                    del c[k]
    return dict(trace=PIN,earlier=audit.PIN,limits=LIMITS,versions=data['versions'],
                groups=groups,runs=runs,pairs=pairs,comparisons=comparisons,sensitivity=drift,stats=stats,
                ns={k:{v:clock_summary(ts) for v,ts in g.items()} for k,g in costs.items()})


if __name__=='__main__':
    save('scored146',score(Path(sys.argv[1])),sys.argv[2:])
