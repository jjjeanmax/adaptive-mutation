"""Only after locking the masks compare against the existing task labels."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

import capture265r as live
from capture265r import HERE, a, ARMS, base, check, verify_or_write
from score259 import groups,reference

LOCK = '7a6ca3adedf810a8331781f148927bb7430536148b771f390f2beb3f7521e546'
DEST = HERE/'score265r.json'


def measure(c,mask,original,q):
    bit = 1<<q
    check(mask==original or mask==original|1)
    c.update(n=1,correct=int(mask==bit),excluded=int(not mask&bit),
             changed=int(mask!=original),lost=int(mask!=original and original==bit),
             recovered=int(not original&bit and bool(mask&bit)))


def supports(c,row):
    c.update(bounded=int(bool(row.support&1)),sliding=int(bool(row.support&2)),
             untrusted=int(bool(row.support&4)))


def ordinary(normal):
    buckets = []
    for run in json.loads(live.SOURCE.read_bytes())['runs']:
        calls = waits = 0
        for method,_,_,status,_ in run['events']:
            if method=='POST':
                if calls:
                    calls = waits = 0
                waits += int(status==409)
            else:
                buckets.append(('subsequent' if calls else 'first')+
                               ('_retry' if waits else '_clean'))
                calls += 1
    check(Counter(buckets)==dict(first_retry=180,first_clean=45,
                                subsequent_retry=360,subsequent_clean=90))
    counts = {}
    for key,entry in normal.items():
        cells = defaultdict(Counter)
        evidence = Counter()
        for row,part in zip(live.unpack(entry),buckets,strict=True):
            if part!='subsequent_retry':
                check(not row.support and row.bounded==row.original)
            supports(evidence,row)
            for name,value in zip(ARMS,row[:-1],strict=True):
                for code in ('all',part):
                    measure(cells[code+'/'+name],value,row.original,0)
        counts[key] = dict(cells=cells,support=evidence)
    check(len(counts)==len(live.CAUSES)*len(live.STEPS))
    return counts


def archive(root,records):
    counts = {mode:defaultdict(Counter) for mode in base.MODES}
    evidence = {mode:Counter() for mode in base.MODES}
    passed = {mode:Counter() for mode in base.MODES}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        for mode in base.MODES:
            cells = counts[mode]
            rows = live.unpack(records.pop(f'{i}/{mode}'))
            check(len(rows)==len(refs))
            for row in rows:
                supports(evidence[mode],row)
            cache = {}
            for name,masks in zip(ARMS,zip(*(r[:-1] for r in rows),strict=True),strict=True):
                if masks not in cache:
                    by_phase = [Counter() for _ in range(6)]
                    part = defaultdict(Counter)
                    for j,mask in enumerate(masks):
                        q = refs[j][3]
                        measure(by_phase[q],mask,rows[j].original,q)
                        if j in first:
                            measure(part['first'],mask,rows[j].original,q)
                    for q,left,right,_ in pairs:
                        ok = masks[left]==1 and masks[right]==1<<q
                        old = rows[left].original==1 and rows[right].original==1<<q
                        part['pairs'].update(n=1,correct=int(ok),lost=int(old and not ok))
                        if q==3:
                            part['q03'].update(n=1,correct=int(ok),lost=int(old and not ok))
                    for q,c in enumerate(by_phase):
                        part['q'+str(q)].update(c)
                        part['all'].update(c)
                    cache[masks] = part,by_phase
                part,by_phase = cache[masks]
                for label,c in part.items():
                    cells[label+'/'+name].update(c)
                if all(c['n'] for c in by_phase):
                    ok = all(5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n']
                             for c in by_phase)
                    passed[mode][name] += int(ok)
                    if name=='original':
                        passed[mode]['full'] += 1
    check(not records)
    for mode,c in counts.items():
        check(passed[mode]['full']==4 and c['all/original']['n']==6088
              and c['q03/original']['n']==3 and c['pairs/original']['n']==524
              and c['first/original']['n']==93)
    return dict(counts=counts,support=evidence,passed=passed)


def score(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(ARMS))
    return dict(forecasts=LOCK,program=a.c.digest(Path(__file__)),
                normal=ordinary(saved['normal']),archive=archive(root,saved['records']),
                corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
