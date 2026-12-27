"""Audit only. Exact block-wise sensitivity to the six pinned duration assumptions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import score224d as d
from score224d import HERE, a, b, c, check, verify_or_write
import bounds135 as clock

LOCK = 'cb2af71fce6d5cf59c08fbbc63bf07e57ee675522a0c91862abeec3f082dea9a'
DEST = HERE/'binding224.json'
FOCUS = 'r04/both_bursts/supported'
NAMES = ('base_fixed','supported')


def blocks(timeline):
    """Match the two pending service rows to returns of entire closed blocks."""
    active = 0
    before = [0,0]
    group = []
    for t,i,client,code,duration,at in timeline:
        if i is not None:
            active += 1
            group.append((i,code,duration,at,t,tuple(before)))
        else:
            lane = clock.ACTORS.index(client)
            active -= 1
            group.append((None,code,duration,t,lane,before[lane]))
            before[lane] = t
        check(0<=active<=2)
        if active==0:
            yield group
            group = []
    check(not group)


def viable(group,order,level,slack):
    """Independent check of a fixed path rather than pruning service candidates."""
    out = {}
    roles = iter(order)
    for i,code,length,x,y,prior in group:
        if i is not None:
            line = next(roles)
            check(line not in out)
            if level>=2 and prior[line]+length>x+slack:
                return False
            out[line] = code,length,y-x
        else:
            want,u,gap = out.pop(y)
            check(code==want)
            if level>=1 and u>length+slack:
                return False
            if level>=2 and (u+gap>length+slack or prior+length>x+slack):
                return False
    check(not out and not list(roles))
    return True


def resolve(rec):
    direct = a.REF.direct(rec)
    timeline = clock.prepare(direct,rec['clients'])
    keys = [k for _,k,e in a.ARCH.p.events(rec) if e['target']!='peer']
    index = {k:i for i,k in enumerate(keys)}
    labels = list(b.s.earlier.prev.reference(rec))
    audit = {k:clock.assign(timeline,*rule) for k,rule in clock.RULES.items()}
    stable = []
    variable = []
    counts = Counter()
    for (seq,roles),group in zip(b.blocks(direct,rec['clients']),blocks(timeline),strict=True):
        check(seq==tuple(row[0] for row in group if row[0] is not None))
        keep = [(pos,index[k]) for pos,k in enumerate(seq) if k in index]
        parts = {}
        for rule,(level,slack) in clock.RULES.items():
            allowed = tuple(v for v in roles if viable(group,v,level,slack))
            check(allowed)
            for k,possible in zip(seq,zip(*allowed,strict=True),strict=True):
                actor = clock.ACTORS[possible[0]] if len(set(possible))==1 else 'ambiguous'
                check(audit[rule][k][0]==actor)
                if k in index and actor=='ambiguous':
                    counts[rule] += 1
            parts[rule] = sorted({tuple(v[p]*labels[i][2] for p,i in keep) for v in allowed})
        if not keep:
            continue
        indices = tuple(i for _,i in keep)
        if len(parts['order'])==1:
            stable.extend(zip(indices,parts['order'][0],strict=True))
        else:
            variable.append((indices,parts))
    check(len(stable)+sum(len(ix) for ix,_ in variable)==len(labels))
    return stable,variable,counts


def decisive(variants,masks,run):
    result = []
    for indices,assignments in variants:
        contributions = []
        for y in assignments:
            active = [i for i,q in zip(indices,y,strict=True) if q==1]
            contributions.append((len(active),sum(masks[i]==2 for i in active)))
        check(len({n for n,_ in contributions})==1)
        low,high = min(contributions)[1],max(contributions)[1]
        if high>low:
            check(len(indices)==2 and len(assignments)==2 and (low,high)==(0,1))
            result.append([run,*indices,low,high])
    return result


def detail(values,blocks):
    q1 = values['q1']
    check(all(w['robust'] for name,w in values.items() if name!='q1'))
    check(q1['low'][1]>=0 and q1['min_n'][0]==q1['max_n'][0])
    low,high = q1['min_correct'][1],q1['max_correct'][1]
    check(high-low==len(blocks))
    required = (4*q1['min_n'][0]+4)//5
    return dict(blocks=blocks,runs=len({r[0] for r in blocks}),required=required,
                min_pass_facts=max(0,required-low) if high>=required else None,
                min_fail_facts=max(0,high-required+1) if low<required else None)

def audit(folder):
    old = json.loads(d.DEST.read_bytes())
    check(verify_or_write(d.DEST,old,False)==LOCK)
    jobs = d.forecasts()
    totals = defaultdict(lambda:defaultdict(lambda:b.extrema([],[],[])))
    info = defaultdict(Counter)
    critical = defaultdict(list)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            stable,variable,counts = resolve(rec)
            info[part].update(counts)
            for mode in c.f.p.MODES:
                rows = jobs.pop(f'{part}/{i}/{mode}')
                for name in NAMES:
                    key = f'{part}/{mode}/{name}'
                    masks = [r[d.NAMES.index(name)] for r in rows]
                    common = b.extrema(stable,[],masks)
                    for rule in clock.RULES:
                        choices = [(idx,parts[rule]) for idx,parts in variable]
                        if key==FOCUS:
                            critical[rule].extend(decisive(choices,masks,i))
                        out = totals[rule][key]
                        b.integrate(out,common)
                        b.integrate(out,b.extrema([],choices,masks))
        print(part,info[part],flush=True)
    stats = {rule:{k:b.summarize(t) for k,t in cases.items()} for rule,cases in totals.items()}
    for key,v in stats['order'].items():
        check(old['extrema'][key]==v)
    details = {r:detail(stats[r][FOCUS],critical[r]) for r in clock.RULES}
    return dict(extrema=stats,unresolved=info,focus=details,lock=LOCK,
                script=a.c.digest(Path(__file__)),rules=a.c.digest(Path(clock.__file__)),
                corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(DEST,result,len(sys.argv)==3))
