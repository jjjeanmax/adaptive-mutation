"""Audit 267B after sealing. A tied event has two label views, never two predictions."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import capture266 as prior
import reference_order146 as order
from score266 import LOCK as PRIOR_LOCK, HERE, a, check, verify_or_write, groups, reference

LOCK = '445c2087911a249cdebd46f4f9a93713ce6b3834dce543a1ea03049741b730e2'
DEST = HERE/'score267b.json'
ARMS = ('baseline','bounded','sliding','forced_control')
VIEWS = ('primary','ordered')


def measure(c, mask, baseline, q, window=False):
    check(0<=q<6 and 1<=baseline<=63 and (mask==baseline or (baseline==25 and mask==8)))
    bit = 1<<q
    correct = mask==bit
    excluded = not mask&bit
    c['n'] += 1
    c['correct'] += correct
    c['excluded'] += excluded
    c['ambiguous'] += mask.bit_count()>1
    c['changed'] += mask!=baseline
    c['lost'] += mask!=baseline and baseline==bit
    c['gained'] += mask!=baseline and correct
    c['new_exclusions'] += excluded and bool(baseline&bit)
    c['window'] += window
    c['correct_with_window'] += window and correct
    c['gain_with_window'] += window and mask!=baseline and correct
    c['new_with_window'] += window and excluded and bool(baseline&bit)


def phases(refs,tags,view):
    check(view in VIEWS)
    out = []
    for r,tag in zip(refs,tags,strict=True):
        check(tag in ('before','after','apart'))
        check((tag!='apart')==(r[2]=='agent' and r[5]))
        out.append(r[4] if view=='ordered' and tag=='before' else r[3])
    return out


def gate(parts):
    if not all(c['n'] for c in parts):
        return None
    return all(5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n'] for c in parts)


def summarize(refs,labels,tags,masks,base,pairs,first):
    part = defaultdict(Counter)
    qp = [part[f'q{q}'] for q in range(6)]
    for j,(r,q,value,b,tag) in enumerate(zip(refs,labels,masks,base,tags,strict=True)):
        check(r[0]<=r[1])
        window = r[0]<r[1]
        measure(qp[q],value,b,q,window)
        if j in first:
            measure(part['first'],value,b,q,window)
        if value!=b:
            part['changes'][f'{tag}/q{r[3]}/q{q}'] += 1
    for cell in qp:
        part['all'].update(cell)
    for q,left,right,_ in pairs:
        check(labels[left]==0 and labels[right]==q and not refs[left][5] and not refs[right][5])
        ok = masks[left]==1 and masks[right]==1<<q
        was = base[left]==1 and base[right]==1<<q
        n = sum(refs[j][0]<refs[j][1] for j in (left,right))
        for key in ('pairs','q03') if q==3 else ('pairs',):
            part[key].update(n=1,correct=int(ok),gained=int(ok and not was),
                             lost=int(was and not ok),positive_sides=n,
                             both_windows=int(n==2),correct_with_window=int(ok and n==2))
    return part,gate(qp)


def unpack(entry,control):
    import capture267b as live
    rows = live.unpack(entry)
    for row,old in zip(rows,prior.unpack(control),strict=True):
        check(row.baseline==old.possible and row._fields==ARMS+('support',))
    return rows


def ordinary(normal,controls):
    parts = []
    for run in json.loads(prior.old.SOURCE.read_bytes())['runs']:
        calls = waits = 0
        for method,_,_,status,_ in run['events']:
            if method=='POST':
                if calls:
                    calls = waits = 0
                waits += int(status==409)
            else:
                parts.append(('subsequent' if calls else 'first')+
                             ('_retry' if waits else '_clean'))
                calls += 1
    check(Counter(parts)==dict(first_retry=180,first_clean=45,
                               subsequent_retry=360,subsequent_clean=90))
    counts = {}
    for key,entry in normal.items():
        cells = defaultdict(Counter)
        evidence = Counter()
        for row,part in zip(unpack(entry,controls.pop(key)),parts,strict=True):
            evidence.update(sliding=int(bool(row.support&1)),bounded=int(bool(row.support&2)))
            for name,value in zip(ARMS,row[:-1],strict=True):
                for code in ('all',part):
                    measure(cells[code+'/'+name],value,row.baseline,0)
        counts[key] = dict(cells=cells,support=evidence)
    check(not controls and len(counts)==len(prior.old.CAUSES)*len(prior.old.STEPS))
    return counts


def archive(root,records,controls):
    modes = prior.base.MODES
    check(len(modes)==len(set(modes))==49)
    counts = {v:{k:defaultdict(Counter) for k in modes} for v in VIEWS}
    evidence = {k:Counter() for k in modes}
    passed = {v:{k:Counter() for k in modes} for v in VIEWS}
    ties = Counter()
    order.provenance(root)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        tags = order.ordering(rec)
        ties.update(tags)
        pairs,first = groups(refs)
        labels = {v:phases(refs,tags,v) for v in VIEWS}
        cache = {}
        for k in modes:
            key = f'{i}/{k}'
            rows = unpack(records.pop(key),controls.pop(key))
            base = tuple(r.baseline for r in rows)
            check(len(rows)==len(refs))
            evidence[k].update(sliding=sum(bool(r.support&1) for r in rows),
                               bounded=sum(bool(r.support&2) for r in rows))
            for arm,values in zip(ARMS,zip(*(r[:-1] for r in rows),strict=True),strict=True):
                for v in VIEWS:
                    sig = (v,base,values)
                    if sig not in cache:
                        cache[sig] = summarize(refs,labels[v],tags,values,base,pairs,first)
                    cells,ok = cache[sig]
                    for name,c in cells.items():
                        counts[v][k][name+'/'+arm].update(c)
                    if ok is not None:
                        passed[v][k][arm] += int(ok)
                        if arm=='baseline':
                            passed[v][k]['full'] += 1
    check(not records and not controls and i==11 and sum(ties.values())==6088)
    check(ties['before']==98 and ties['after']==7)
    for v in VIEWS:
        for k in modes:
            c = counts[v][k]
            check(passed[v][k]['full']==4)
            for name in ARMS:
                check(c['all/'+name]['n']==6088 and c['first/'+name]['n']==93)
                check(c['q03/'+name]['n']==3 and c['pairs/'+name]['n']==524)
                check(c['all/'+name]['window']==400)
                for tag in ('all','first',*(f'q{p}' for p in range(6))):
                    b,d = c[tag+'/baseline'],c[tag+'/'+name]
                    check(d['n']==b['n'] and d['correct']==b['correct']+d['gained']-d['lost'])
                    check(d['excluded']==b['excluded']+d['new_exclusions'])
    return {v:dict(counts=counts[v],passed=passed[v]) for v in VIEWS} | dict(tags=ties,support=evidence)


def score(root):
    import capture267b as live
    check(a.c.digest(prior.DEST)==PRIOR_LOCK and a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    controls = json.loads(prior.DEST.read_bytes())
    check(controls['pins']==prior.pins() and saved['pins']==live.pins())
    check(saved['arms']==list(ARMS))
    return dict(forecasts=LOCK,control=PRIOR_LOCK,program=a.c.digest(Path(__file__)),
                order_source=a.c.digest(Path(order.__file__)),
                normal=ordinary(saved['normal'],controls['normal']),
                archive=archive(root,saved['records'],controls['records']),
                corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
