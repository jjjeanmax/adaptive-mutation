"""Audit task identities, write journal, settled counters, exact elapsed times."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import live249b as x
from live249b import HERE, LOCK, digest, read, check, MODES, CASES
from score243f import median2

OUT = HERE/'score249b.json'
PIN = 'b2f683ca8f195f69f49958257950a93478a57df549bfe16dfdc15c6b4447f68c'


def sample(seq):
    ordered = sorted(seq)
    return dict(n=len(seq),min_ns=ordered[0],median2_ns=median2(ordered),
                p95_ns=ordered[(95*len(seq)-1)//100],max_ns=ordered[-1])


def effects(case):
    if case in ('none','rollback','locked'):
        return [], None
    if case=='unrelated':
        return [4],4
    if case=='common':
        return [3,3],None
    side = int(case[-1])+1
    return ([side],side) if case.startswith('change') else ([side,side],None)


def positions(case,journal,real,observed,results,pairs):
    events,edited = effects(case)
    check(journal==events and real==[[j,13 if j==edited else 12,1] for j in range(1,5)])
    check(len(observed)==len(results)==len(pairs)==2 and {p[0] for p in pairs}=={0,1})
    for (side,mask,life),item,row in zip(pairs,observed,results,strict=True):
        same,wide,current,stored,pair,checked,used,done,returned,limit = row
        check(all(type(v) is bool for v in (same,wide,current,stored)))
        check(all(type(v) is int for v in row[5:]) and 0<life==limit<=x.x.GAP)
        check(returned>0)
        changed = side+1 in events or 3 in events
        if case=='locked':
            check(not (same or wide or stored or current) and item is None)
            check(tuple(pair)==x.x.UNKNOWN and checked==used==done==-1)
        else:
            check(stored and 0<checked<=used<=done<=returned)
            check(same==(edited!=side+1) and wide==(not events))
            check(current==(not changed))
            check(tuple(pair)==(mask if current else x.x.UNKNOWN))
            check(item==[3,*pair])
        yield changed,mask,stored,checked,used,done,returned,limit,(
            ('application',True),('value',same),('global',wide),('scoped',current))


def audit(data,source):
    check(x.pins()==data['pins']==json.loads(LOCK.read_bytes()))
    check(data['corporate'] is data['original_delivery'] is None)
    all_counts = defaultdict(lambda:defaultdict(Counter))
    timing = defaultdict(list)
    totals = Counter()
    seen = set()
    for trial,job in zip(data['rows'],x.schedule(source),strict=True):
        i,mode,rev,g,c,pairs = job
        check(trial[:5]==[i,mode,rev,g,c] and job[:5] not in seen)
        seen.add(job[:5])
        case = CASES[c]
        tag = f'{MODES[mode]}/{rev}/'+case.rstrip('01')
        for change,mask,stored,checked,used,done,returned,limit,arms in positions(
                case,*trial[5:],pairs):
            totals.update(n=1,stored=int(stored),no_record=int(not stored),
                          retained=int(stored and not change),late_return=int(returned>=limit),
                          withheld=int(stored and change),
                          reported=int(stored and not change and mask[0].bit_count()==1))
            for method,keep in arms:
                all_counts[tag][method].update(n=1,stale=int(change),valid=int(not change),
                     false_keep=int(keep and change),kept=int(keep and not change),
                     stale_single=int(keep and change and mask[0].bit_count()==1))
            if stored:
                timing['commit'].append(done)
                timing['returned'].append(returned)
                timing[tag].append(done)
                totals.update(tied=int(checked==used),timely=int(done<limit),
                              strict=int(checked<used<done<limit))
            else:
                timing['busy'].append(returned)
    check(len(seen)==553*44 and len(all_counts)==32 and totals['n']==48664)
    check(data['stored']==totals['stored']==44240)
    original = [rows['scoped'] for k,rows in all_counts.items() if k.endswith('/none')]
    check(len(original)==4 and all(c['kept']==c['n']==1106 for c in original))
    return dict(totals=totals,counts=all_counts,timing={k:sample(seq) for k,seq in timing.items()},
                pins=PIN,sqlite=data['sqlite'],python=data['python'],
                interpretation_control=dict(unchanged_per_order_mode=original[0]['n'],
                      detected=sum(c['n']-c['kept'] for c in original),
                      hypothetical=True),corporate=None,original_delivery=None)


def run(write):
    check(digest(x.OUT)==PIN)
    report = audit(read(x.OUT),read(x.x.OUT))
    raw = x.pack(report)
    if write:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes()==raw)
    print(digest(OUT))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    run(bool(sys.argv[1:]))
