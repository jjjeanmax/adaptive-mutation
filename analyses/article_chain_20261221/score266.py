"""Only after locking the masks compare against the existing task labels."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

import capture266 as live
from capture266 import HERE, a, ARMS, base, check, verify_or_write
from score259 import groups,reference

LOCK = 'ae64d53d9f4c5429b1c7643b3d95ebfd42c6f0e5c434593ddcdd31adfd6501bb'
DEST = HERE/'score266.json'


def measure(c,mask,baseline,q):
    bit = 1<<q
    check(mask==baseline or mask==baseline|1 or mask==1)
    c.update(n=1,correct=int(mask==bit),excluded=int(not mask&bit),
             changed=int(mask!=baseline),lost=int(mask!=baseline and baseline==bit),
             recovered=int(not baseline&bit and bool(mask&bit)),
             gained=int(mask==bit and baseline!=bit),ambiguous=int(mask.bit_count()>1))


def supports(c,row):
    c.update(possible=int(bool(row.support&1)),received=int(bool(row.support&2)))


def ordinary(normal):
    buckets = []
    for run in json.loads(live.old.SOURCE.read_bytes())['runs']:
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
            if part!='subsequent_clean':
                check(not row.support and row.possible==row.baseline)
            supports(evidence,row)
            for name,value in zip(ARMS,row[:-1],strict=True):
                for code in ('all',part):
                    measure(cells[code+'/'+name],value,row.baseline,0)
        counts[key] = dict(cells=cells,support=evidence)
    check(len(counts)==len(live.old.CAUSES)*len(live.old.STEPS))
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
            for row,v in zip(rows,refs,strict=True):
                supports(evidence[mode],row)
                if row.support:
                    evidence[mode][f'q{v[3]}'] += 1
            cache = {}
            for name,masks in zip(ARMS,zip(*(r[:-1] for r in rows),strict=True),strict=True):
                if masks not in cache:
                    by_phase = [Counter() for _ in range(6)]
                    part = defaultdict(Counter)
                    for j,mask in enumerate(masks):
                        q = refs[j][3]
                        measure(by_phase[q],mask,rows[j].baseline,q)
                        if j in first:
                            measure(part['first'],mask,rows[j].baseline,q)
                    for q,left,right,_ in pairs:
                        ok = masks[left]==1 and masks[right]==1<<q
                        old = rows[left].baseline==1 and rows[right].baseline==1<<q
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
                    if name=='baseline':
                        passed[mode]['full'] += 1
    check(not records)
    for mode,c in counts.items():
        check(passed[mode]['full']==4 and c['all/baseline']['n']==6088
              and c['q03/baseline']['n']==3 and c['pairs/baseline']['n']==524
              and c['first/baseline']['n']==93)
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
