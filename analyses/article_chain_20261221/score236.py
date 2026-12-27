"""Paired review of sealed forecasts. No timer is run on the new method here."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture236 as h
import reference_order146 as order
import score235 as timing
from capture236 import HERE, a, check, f, s, codec, verify_or_write, EARLY, LABELS, MODES
from score234c import b, bounds, change, joint

LOCK = 'f933228698cc1794692ef165325cfb0287e9f1e9e5b3a6578995783d2c52affe'
DEST = HERE/'score236.json'


def load():
    data = json.loads(h.DEST.read_bytes())
    check(verify_or_write(h.DEST,data,False)==LOCK and data['pins']==h.pins())
    check(data['local']==list(LABELS) and data['earlier']==list(EARLY))
    return data['records']


def masks(entry, names, base):
    rows = codec.decode(entry, len(names))
    check(len(rows)==len(base))
    for before, row in zip(base, rows, strict=True):
        check(row[0]==before and all(x & before == before for x in row))
    return dict(zip(names,zip(*rows,strict=True),strict=True))


def gates(rows):
    return [q for q, x in enumerate(rows) if x['n'] and
            5*x['correct'] >= 4*x['n'] and 20*x['excluded'] <= x['n']]


def compare(g, refs, tags, back, first, pairs, base, col, ready=None):
    """C always requires a singleton. An undelivered mask cannot erase E."""
    by_q = [Counter() for q in range(6)]
    for j, (r, tag, old, new) in enumerate(zip(refs,tags,base,col,strict=True)):
        q = r[3]
        counters = s.unit(old,new,q)
        if ready is not None and not ready[j]:
            counters.update(correct=0,lost=0,gain=0)
        by_q[q].update(counters)
        buckets = ['all', f'q{q}', tag, f'{tag}_q{q}']
        if j in first:
            buckets.append('first')
        if j in back:
            buckets.append('return')
        for bucket in buckets:
            g[bucket].update(counters)
    for q,left,right,_ in pairs:
        usable = ready is None or ready[left] and ready[right]
        good = usable and col[left]==1 and col[right]==1<<q
        prev = usable and base[left]==1 and base[right]==1<<q
        g['pair'].update(n=1, correct=int(good), lost=int(prev and not good))
    return by_q


def windows(records, key, expected):
    batches = [records[key+'/'+arm][0] for arm in ('plain','split','notice')]
    flags = []
    for group in zip(*batches,strict=True):
        for entries in zip(*(g[1] for g in group),strict=True):
            plain,split,test = map(timing.Row._make, entries)
            check(test.sent_main==expected[len(flags)])
            flags.append(timing.windows(test,plain,split)[2])
    check(len(flags)==len(expected))
    return flags


def local(root,data):
    order.provenance(root)
    records, prior = timing.load(), s.load()
    stats = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    for i,rec in enumerate(f.m.source(root)):
        refs = s.t.prior.reference(rec)
        tags = order.ordering(rec)
        pairs, first = s.t.prior.groups(refs)
        back = {j for j,r in enumerate(refs) if r[3]==1 and not r[5] and r[7]
                and rec['truth'][r[7]-1]['state']==4}
        for mode in MODES:
            prefix = f'{i}/{mode}'
            base = [x[0] for x in s.h.decode(prior[prefix+'/notice'])]
            table = masks(data.pop('r08b/'+prefix),LABELS,base)
            for name,col in table.items():
                k = mode+'/'+name
                runs[k].append(compare(stats[k],refs,tags,back,first,pairs,base,col))
            for size in timing.SIZES:
                for repeat in range(2):
                    flags = windows(records, f'{prefix}/{repeat}/{size}', base)
                    for name in ('base','matched','joint'):
                        k = f'{mode}/{size}/{repeat}/{name}'
                        runs[k].append(compare(stats[k],refs,tags,back,first,pairs,
                                               base,table[name],flags))
    check(a.c.digest(timing.DEST)=='3d4cb6ed2b652790e8da6539ea88a52210d8945d2c3dc1ca8c08e7120a5339e9')
    old = json.loads(timing.DEST.read_bytes())['stats']
    for k,g in stats.items():
        check((g['all']['n'],g['pair']['n'],g['first']['n'],g['return']['n'])==(6088,524,93,53))
        check(g['all']['gain']==g['all']['extra']==0)
        g['passed'] = gates([g[f'q{q}'] for q in range(6)])
        full = {i:gates(row) for i,row in enumerate(runs[k]) if all(x['n'] for x in row)}
        check(len(full)==4)
        g['full'] = full
        if k.count('/')==3 and k.endswith('/base'):
            prev = old[k[:-4]+'notice/main']
            for cat in ('all','pair','first',*(f'q{q}' for q in range(6))):
                check(g[cat]['correct']==prev[cat]['timely'])
    return dict(stats=stats, runs=runs)


def earlier(folder,data):
    stats = defaultdict(lambda:defaultdict(Counter))
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    runs = defaultdict(list)
    old = json.loads(h.p.SEAL.read_bytes())
    check(verify_or_write(h.p.SEAL,old,False)==h.score232.LOCK)
    benchmark = json.loads(h.score232.DEST.read_bytes())
    check(benchmark['seal']==h.score232.LOCK)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            refs = list(b.prev.reference(rec))
            pairs = list(b.paired(refs,list(b.observations(rec))))
            events = [e for _,_,e in a.ARCH.p.events(rec) if e['target']!='peer']
            times = [u['time_s'] for u in rec['truth']]
            back = set()
            for j,e in enumerate(events):
                slot = bisect_right(times,e['received_s'])-1
                if slot>0 and refs[j][2]==1 and rec['truth'][slot-1]['state']==4:
                    back.add(j)
            known,blocks,info = bounds.split(rec)
            for mode in MODES:
                prefix = f'{part}/{i}/{mode}'
                base = [x[2] for x in h.p.decode(old['records'][prefix])]
                check(len(base)==len(refs)==info['n'])
                for name,col in masks(data.pop(prefix),EARLY,base).items():
                    k = f'{part}/{mode}/{name}'
                    g = stats[k]
                    est = bounds.extrema(known,blocks,col)
                    bounds.integrate(totals[k],est)
                    complete = all(v[4][0] for v in est)
                    good = [q for q,v in enumerate(est) if v[4][0] and bounds.robust(v)]
                    runs[k].append(dict(n=len(refs),complete=complete,passed=good))
                    delta = change(known,blocks,base,col)
                    check(delta['max_extra']==0 and delta['max_gain']<=0)
                    g['all'].update(n=len(base),full=int(complete),runs=1,
                        full_pass=int(complete and len(good)==6),
                        changed=sum(x!=y for x,y in zip(base,col,strict=True)),**delta)
                    g['back'].update(joint(known,blocks,base,col,back))
                    for j,(_,q,_,onset,_) in enumerate(refs):
                        if onset=='strict':
                            b.tally(g['first'],col[j],q,base[j])
                    for q,l,r in pairs:
                        prev = base[l]==1 and base[r]==1<<q
                        hit = col[l]==1 and col[r]==1<<q
                        g['pairs'].update(n=1,correct=int(hit),loss=int(prev and not hit))
        print(part,flush=True)
    for k,g in stats.items():
        part,mode,arm = k.split('/')
        check(g['all']['n']==a.N[part])
        g['limits'] = bounds.summarize(totals[k])
        g['passed'] = [q for q,line in enumerate(totals[k]) if bounds.robust(line)]
        if arm=='base':
            check(g['limits']==benchmark['limits'][f'{part}/{mode}/every'])
    return dict(stats=stats,runs=runs)


def audit(root,folder):
    data = load()
    result = dict(local=local(root,data),transfer=earlier(folder,data))
    check(not data)
    return dict(**result,seal=LOCK,script=a.c.digest(Path(__file__)),
                corporate=None,timely=None,prior_timing=timing.LOCK)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
