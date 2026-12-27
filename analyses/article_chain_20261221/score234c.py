"""Evaluate forecasts without retrofitting task ownership into prediction."""
from collections import Counter,defaultdict
from bisect import bisect_right
from pathlib import Path
import json
import sys

import capture234c as h
import score234 as local
import score232 as prior
from score232 import b, bounds, change
from capture234c import HERE,a,check,MODES,NAMES,verify_or_write

LOCK = '2e373226d62f8e718940028b177331df6202c64006596576ba243a1926e865ea'
DEST = HERE/'score234c.json'


# The archived predictions predate stricter input validation. Only allow the
# exact capture or its reviewed validation patch. Still check the old digest
# in the archive and require every unrelated dependency to match exactly.
MODULE = 'phase_request_context_boundary.py'
CAPTURE = 'ee1db7469cf99a899a5bb7187143106630f511f75d5be020ebfee4265e8a42e9'
REVIEW = 'fc46e31fbf8e7fc2503bee007d197ea0c52223154961131397adc8a3de7861a0'


def capture_pins():
    pins = h.pins()
    check(pins['added'][MODULE] in (CAPTURE, REVIEW))
    pins['added'][MODULE] = CAPTURE
    return pins


def load():
    data = json.loads(h.DEST.read_bytes())
    check(verify_or_write(h.DEST,data,False)==LOCK and data['pins']==capture_pins() and
          data['names']==list(NAMES))
    return data['records']


def recent(root,data):
    old = local.load()
    stats = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    for i,rec in enumerate(h.f.m.source(root)):
        refs = h.h.t.prior.reference(rec)
        pairs,first = h.h.t.prior.groups(refs)
        for mode in MODES:
            prefix = f'{i}/{mode}'
            updated = h.decode(data.pop('r08b/'+prefix),2)
            baseline = h.h.decode(old[prefix+'/notice'])
            for pos,cut in enumerate(('main','fixed')):
                k = f'{mode}/{cut}'
                g = stats[k]
                run = [Counter() for q in range(6)]
                for j,(r,prev,cur) in enumerate(zip(refs,baseline,updated,strict=True)):
                    q = r[3]
                    tags = ['all',f'q{q}','edge' if r[5] else 'interior']
                    if q==1 and r[7] and rec['truth'][r[7]-1]['state']==4:
                        tags.append('back')
                        if not r[5]:
                            tags.append('back_inside')
                    if j in first:
                        tags.append('first')
                    d = local.unit(prev[pos],cur[pos],q)
                    for tag in tags:
                        g[tag].update(d)
                    run[q].update(d)
                runs[k].append(run)
                for q,l,r,_ in pairs:
                    good = updated[l][pos]==1 and updated[r][pos]==1<<q
                    orig = baseline[l][pos]==1 and baseline[r][pos]==1<<q
                    g['pairs'].update(n=1,correct=int(good),lost=int(orig and not good),
                                      gain=int(good and not orig))
    for k,g in stats.items():
        check((g['all']['n'],g['pairs']['n'],g['first']['n'])==(6088,524,93))
        g['passed'] = local.passes([g[f'q{i}'] for i in range(6)])
        g['full_pass'] = sum(len(local.passes(r))==6 for r in runs[k])
    return dict(stats=stats,runs=runs)


def joint(known,blocks,base,col,back):
    # Extrema are over whole feasible label vectors, separately for each
    # quantity. Deltas compare two methods under the SAME assignment.
    def tally(rows):
        count = correct = excluded = diff = extra = 0
        for j,q in rows:
            if q==1 and j in back:
                count += 1
                correct += col[j]==2
                excluded += not col[j]&2
                diff += int(not col[j]&2)-int(not base[j]&2)
            elif q!=1:
                extra += int(bool(base[j]&(1<<q)) and not col[j]&(1<<q))
        return count,correct,excluded,diff,extra
    fields = ('n','correct','excluded','delta_e','extra_non_q1')
    start = tally(known)
    lo,hi = list(start),list(start)
    for indexes,variants in blocks:
        options = [tally(zip(indexes,ys,strict=True)) for ys in variants]
        for j,values in enumerate(zip(*options,strict=True)):
            lo[j] += min(values)
            hi[j] += max(values)
    return {f'{prefix}_{name}':v for prefix,row in [('min',lo),('max',hi)]
            for name,v in zip(fields,row,strict=True)}


def earlier(folder,data):
    stats = defaultdict(lambda:defaultdict(Counter))
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    history = json.loads(prior.DEST.read_bytes())
    check(history['seal']==h.OLD and history['script']==a.c.digest(HERE/'score232.py'))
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
                rows = h.decode(data.pop(f'{part}/{i}/{mode}'),len(NAMES))
                check(len(rows)==len(refs)==info['n'])
                for arm,col in zip(NAMES,zip(*rows,strict=True),strict=True):
                    if arm=='original':
                        base = col
                    k = f'{part}/{mode}/{arm}'
                    g = stats[k]
                    est = bounds.extrema(known,blocks,col)
                    bounds.integrate(totals[k],est)
                    complete = all(v[4][0] for v in est)
                    g['all'].update(n=len(rows),full=int(complete),runs=1,
                        full_pass=int(complete and all(bounds.robust(v) for v in est)),
                        changed=sum(x!=y for x,y in zip(base,col)),**change(known,blocks,base,col))
                    g['back'].update(joint(known,blocks,base,col,back))
                    for j,(_,q,_,onset,_) in enumerate(refs):
                        if onset=='strict':
                            b.tally(g['first'],col[j],q,base[j])
                    for q,l,r in pairs:
                        prev = base[l]==1 and base[r]==1<<q
                        good = col[l]==1 and col[r]==1<<q
                        g['pairs'].update(n=1,correct=int(good),gain=int(good and not prev),
                                          loss=int(prev and not good))
        print(part,flush=True)
    for k,g in stats.items():
        part,mode,arm = k.split('/')
        check(g['all']['n']==a.N[part])
        g['limits'] = bounds.summarize(totals[k])
        g['passed'] = [q for q,line in enumerate(totals[k]) if bounds.robust(line)]
        if arm=='original':
            check(g['limits']==history['limits'][f'{part}/{mode}/every'])
    return stats


def audit(root,folder):
    data = load()
    result = dict(local=recent(root,data),transfer=earlier(folder,data))
    check(not data)
    return dict(**result,seal=LOCK,script=a.c.digest(Path(__file__)),corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,audit(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
