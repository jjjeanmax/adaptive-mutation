"""Join the sealed projection to client logs and summarize paired decisions."""
from collections import Counter, defaultdict
from hashlib import sha256
import sys

import capture155 as a
from capture155 import (ALL, STEP, NAMES, MODES, HERE, check, digest, pack, read,
                        save, t, unpack)

SEAL = 'ffdda5da0d7719d48d387e87b5456ef01e971cc1e81301f273a826423d774ad6'
PHASES = (0,1,3,4)
GRIDS = (1,1_000_000,50_000_000)


def classify(mask, q):
    check(type(mask) is int and 0<mask<=ALL and q in PHASES)
    if not mask & (1<<q):
        return 'excluded'
    return 'right' if mask == 1<<q else 'ambiguous'


def record(c,mask,q):
    c['n'] += 1
    c[classify(mask,q)] += 1
    c['unresolved'] += int(mask.bit_count()>1)
    c['size'] += mask.bit_count()


def change(c,previous,answer):
    last,old = previous
    q,new = answer
    exact = (old==1<<last and new==1<<q)
    named = old.bit_count()==1 and new.bit_count()==1
    if last!=q:
        c['changed'] += 1
        c['both_right'] += int(exact)
        c['detected'] += int(named and old!=new)
        c['still_old'] += int(new==1<<last)
    else:
        c['steady'] += 1
        c['false_change'] += int(named and old!=new)
        c['steady_right'] += int(exact)


def same(markers, left, right, cut):
    x,y = (a.prefix(seq,cut) for seq in (left,right))
    check(x and y)
    markers['n']+=1
    markers['count'] += int(len(x)==len(y))
    markers['size'] += int(tuple(v.size for v in x)==tuple(v.size for v in y))
    for step in GRIDS:
        def project(events):
            return [(v.occurred_ns//step,v.received_ns//step,v.size) for v in events]
        markers[str(step)] += int(project(x)==project(y))


def qualify(r, streams):
    obs = r['decision_observation']
    check(obs['end_s']==r['controller_decision']['observation_cutoff_s']
          <=r['controller_decision']['decision_s'])
    audit = r['evaluation_only']
    check(audit['legit_error'] is None and audit['agent_error'] is None)
    check(len(streams)==1+int(r['case']['agent']))
    check(set(streams)=={audit[p+'_session_key'] for p in ('legit','agent')
                         if audit[p+'_session_key']})
    events = t.partition(obs)
    first = [es[0] for es in events.values()]
    check(all(e['method']=='GET' for e in first))
    equal_get = len({tuple(e[k] for k in t.ROUTE) for e in first})==1
    return equal_get, t.jointly_identified(first, audit)


def summarize(tape):
    check(tape['pins']==a.pins() and tuple(tape['methods'])==NAMES and tuple(tape['modes'])==MODES)
    check(set(tape['series']) == set(a.PILOTS)|set(a.SERIES))
    counts, paired, changes, ties, integrity = (defaultdict(Counter) for _ in range(5))
    for name in (*a.PILOTS,*a.SERIES):
        sample = 'pilot' if name in a.PILOTS else 'ci'
        part = tape['series'][name]
        data = unpack(part['answers'])
        check(part['sha']==sha256(pack(data)).hexdigest() and len(data)==part['blocks'])
        records = (r for r in a.records(name) if name in a.PILOTS or r['spec']['block']>=20)
        length = 0
        for row, answers in zip(records,data,strict=True):
            groups,stop = a.streams(row)
            length += sum(map(len,groups.values()))
            paired_get, linked = qualify(row, groups)
            audit = integrity[name]
            audit['blocks'] += 1
            pair = len(groups)==2
            audit['paired'] += int(pair)
            audit['same_get'] += int(pair and paired_get)
            audit['joint'] += int(linked)
            old = {}
            cuts = a.windows(groups,stop)
            for i,(cut,batch) in enumerate(zip(cuts,answers,strict=True)):
                roles = tuple(a.reference(row,k,cut) for k in groups)
                check(0 in roles)
                times = ['first'] if not i else []
                if i==len(cuts)-1:
                    times.append('last')
                if pair:
                    for m in times:
                        same(ties[f'{sample}/{m}'],*groups.values(),cut)
                for mode,trial in zip(MODES,batch,strict=True):
                    check(len(trial)==len(groups))
                    for method,col in zip(NAMES,zip(*trial,strict=True),strict=True):
                        head = f'{sample}/{mode}/{method}'
                        correct = all(mask==1<<q for q,mask in zip(roles,col,strict=True))
                        error = any(not mask&(1<<q) for q,mask in zip(roles,col,strict=True))
                        for slot,(q,mask) in enumerate(zip(roles,col,strict=True)):
                            if i:
                                change(changes[head],old[head,slot],(q,mask))
                            old[head,slot]=(q,mask)
                            for m in times:
                                key = f'{head}/{m}'
                                record(counts[f'{key}/q{q}'],mask,q)
                                record(counts[f'{key}/all'],mask,q)
                        if pair:
                            for m in times:
                                key = f'{head}/{m}'
                                c = paired[key]
                                c['n'] += 1
                                c['both'] += int(correct)
                                c['excluded'] += int(error)
                                c['unique'] += int(linked)
                                c['unique_both'] += int(linked and correct)
                                if mode=='clean':
                                    paired[f'{name}/{method}/{m}'].update(n=1,both=int(correct),
                                                                            excluded=int(error))
        check(length == part['events'])
    for k,c in counts.items():
        check(c['n']==c['right']+c['excluded']+c['ambiguous'])
        c['logical'] = c['right']*5>=c['n']*4 and c['excluded']*20<=c['n']
    return dict(seal=SEAL,groups=counts,pairs=paired,transitions=changes,coincidence=ties,
                integrity=integrity)


if __name__=='__main__':
    check(digest(HERE/'sealed155.json')==SEAL)
    save('score155',summarize(read('sealed155')),sys.argv[1:])
