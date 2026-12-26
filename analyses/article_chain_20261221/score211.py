"""Join previously sealed outputs to scenario truth. Keep the two clocks separate."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import sys
import zlib

import capture211 as c
import score209 as old
import score210c as previous
from capture211 import p, t, v, prior, ARCH, HERE, check, digest, Comparison

PIN = 'f3992be814f6f6a234152f2005c385a7c9a51869b5fc3b88b925b3cc3f948a23'
ARMS = Comparison._fields[:5]


def decode(cols, baseline, n):
    check(len(cols)==len(Comparison._fields) and cols[0]==baseline)
    raw = [zlib.decompress(b64decode(x,validate=True)) for x in cols]
    check(all(len(x)==n for x in raw))
    for row in map(Comparison._make,zip(*raw,strict=True)):
        m = row.baseline
        check(all(1<=x<=63 for x in row[:5]) and row.support<=63
              and row.branched<=row.hidden<=1)
        check(row.always==(m | int(bool(m&16))) and row.archived in (m,row.always))
        check(row.conditional==(row.always if row.support&1 else m)
              and row.archived & row.conditional==row.archived)
        if row.consensus!=row.conditional:
            check(m&17==17 and row.consensus==row.support and row.consensus in (1,16))
        yield row


def add(cell, row, truth, timing=None):
    base = row.baseline
    for name,value in zip(ARMS,row[:5],strict=True):
        target = cell[name]
        hit = value==truth
        error = not value & truth
        target.update(n=1, correct=int(hit), excluded=int(error),
                      changed=int(value!=base), lost=int(base==truth and not hit),
                      gained=int(base!=truth and hit), fixed=int(not base&truth and not error),
                      extra=int(bool(base&truth) and error),
                      wrong=int(value.bit_count()==1 and error))
        if timing is not None:
            ok,on_time,control = timing
            target.update(timely=int(ok and on_time and hit),
                          before_control=int(ok and on_time and hit and control),
                          applied_errors=int(ok and error))


def delays(mode, groups, records, job, rows, labels, output):
    for g,((_,batch),record) in enumerate(zip(groups,t.unpack(records['trace']),strict=True)):
        table = old.parse(record,job,g)
        _,issued,_,sent,_,_,ready,_,chosen,use,_,ok = table['early']
        control = table['control'][9]
        for j,_,_ in batch:
            right = rows[j].baseline==1<<labels[j]
            for k in ('all','q'+str(labels[j])):
                output[mode+'/'+k].update(
                    n=1, issued_before_control=int(issued<control),
                    correct_before_control=int(right and issued<control), correct=int(right),
                    unavailable=int(right and not ok), tied=int(right and ok and chosen==use),
                    timely=int(right and ok and chosen<use and chosen<old.LIMIT),
                    late_issue=int(right and not ok and issued>=ready),
                    already_sent=int(right and not ok and sent<ready))


def cells():
    return defaultdict(Counter)


def validate_counts(counts):
    full = p.c.read('score207')['counts']
    for k,out in counts.items():
        check(all(out['baseline'][j]==full[k]['baseline'][j]
                  for j in ('n','correct','excluded','wrong')))
        for arm in ARMS:
            a = out[arm]
            check(a['correct']==out['baseline']['correct']+a['gained']-a['lost']
                  and a['excluded']==out['baseline']['excluded']+a['extra']-a['fixed'])
            if arm!='consensus':
                check(not a['gained'] and not a['extra'])


def local(doc):
    records = p.c.read('live207b')['rows']
    c.ordinary.grade(records)
    cells_by_job = defaultdict(cells)
    for (calls,_),rows,job in zip(records,t.unpack(doc['post']),c.ordinary.l.design(),strict=True):
        check(len(rows)==24)
        for raw,r in zip(calls[-24:],rows,strict=True):
            z = Comparison(*r)
            check(z.baseline==raw[5][0])
            for tag in ('all','long' if job[3] else 'short'):
                add(cells_by_job[tag],z,1)
    summary = previous.local()
    sample = Comparison(*doc['shape'])
    check(all(x['n']==x['before'] for x in summary.values()) and sample.baseline==16)
    return dict(heldout=cells_by_job,sum_template=sample._asdict(),
                prior_counts={k:r['n'] for k,r in summary.items()})


def audit(folder,root):
    check(digest(HERE/'sealed211.json')==PIN and digest(HERE/'live209.json')==old.PIN)
    doc = p.c.read('sealed211')
    check(doc['pins']==c.pins() and tuple(doc['fields'])==Comparison._fields)
    baseline = c.ordinary.prior.verified()[0]
    times = p.c.read('live209')['records']
    prepared = p.c.read('sealed209')['records']
    matched = defaultdict(cells)
    counts,per = defaultdict(cells),defaultdict(cells)
    missing, numbers = Counter(),Counter()
    clocks, support = defaultdict(Counter),defaultdict(Counter)
    job = 0
    for part in prior.PARTS:
        for i,rec in enumerate(ARCH.series(folder,root,part)):
            if part=='r08b':
                refs = old.old.prior.b.reference(rec)
                labels = [r[3] for r in refs]
                pairs,_ = old.old.prior.b.groups(refs)
                groups = p.source(rec)[1]
            else:
                raw,labels,lost = ARCH.frozen.c.model.w.p.assigned(rec)
                check(raw==prior.legacy(rec)[0])
                missing[part] += lost
                pairs = []
            n = len(labels)
            numbers[part] += n
            for mode in v.MODES:
                for case in prior.CASES if part=='r08b' else ('pair',):
                    tag = f'{part}/{mode}/{case}'
                    k = f'{mode}/{i}/{case}'
                    key = f'{part}/{k}'
                    rows = list(decode(doc['jobs'].pop(key),baseline.pop(key)[0],n))
                    timing = None
                    if part=='r08b' and case=='pair':
                        records = times.pop(k)
                        pred = [x.baseline for x in rows]
                        _,w,_ = old.join(records,groups,job,pred,prepared[k]['prepared'])
                        timing = w['early']
                        delays(mode,groups,records,job,rows,labels,clocks)
                        job += 1
                    for j,(row,y) in enumerate(zip(rows,labels,strict=True)):
                        truth = 1<<y
                        when = timing[j] if timing else None
                        qtag = tag+'/q'+str(y)
                        add(counts[qtag],row,truth,when)
                        if case=='pair' and y in (0,4):
                            add(per[key+'/q'+str(y)],row,truth,when)
                        if row.baseline==16:
                            for group in (tag+'/all',qtag):
                                support[group].update(n=1, unseen=int(not row.support),
                                    no_q4=int(not row.support&16), routine=int(bool(row.support&1)),
                                    both=int(row.support&17==17), hidden=row.hidden, branch=row.branched)
                    for q,l,r,_ in pairs:
                        if q==4:
                            check(labels[l]==0 and labels[r]==4)
                            for arm,a,b in zip(ARMS,rows[l][:5],rows[r][:5],strict=True):
                                correct = a==1 and b==16
                                cell = matched[tag][arm]
                                cell.update(n=1,correct=int(correct))
                                if timing:
                                    cell['timely'] += int(correct and all(timing[j][0] and timing[j][1]
                                                                           for j in (l,r)))
        print(part,i+1,flush=True)
    check(job==24 and not times and not baseline and not doc['jobs'] and numbers==c.COUNTS)
    check(missing=={'test':314,'r06':1950})
    validate_counts(counts)
    for key,cell in clocks.items():
        check(cell['correct']==sum(cell[x] for x in ('unavailable','tied','timely')))
    return dict(seal=PIN, counts=counts, matched=matched, per_run=per, support=support,
                clocks209=clocks, local=local(doc['local']), available=numbers,
                unassigned=missing, corporate=None, measured_211=None)


if __name__=='__main__':
    t.save('score211',audit(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
