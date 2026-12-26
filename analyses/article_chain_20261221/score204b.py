"""Audit only completed prior outcomes. Compare the same base decisions at every step."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict204b as trial
import bounds204 as limits
from score204 import HERE, save, digest, check, c, p, b, unpack, markers, live, MODES, SEAL
from prepare135 import pack

CAPTURE = '935545d1300bd0a046e9bf144d892211f5b498c45d9ac8ba6d951e4966e8d544'


def decode(item,n):
    masks,flags = item
    rows = unpack({'masks':masks},n)
    return list(zip(rows,markers(flags,n),strict=True))


def variant(items,k):
    return [ev.variants(base)[k] for base,ev in items]


def measured_keys():
    """Reconstruct equality classes from the clocks of the actual 204 reads."""
    records = c.read('live204')['records']
    measured = []
    for job in records:
        batches = []
        for j,(key,_,_,run) in enumerate(job):
            session,_,_,request,host,page = key
            field = limits.Intake(limits.Query(request,session,page,'GET'),host)
            link = limits.Link(request,session)
            batches.append((run[0][1],((j,field,link),)))
        measured.extend(v for _,v in limits.observations(batches,[200]*4))
    check(measured==list(limits.controls(True)))
    return measured


def local(data):
    check(len(data)==16)
    records = c.read('live204')['records']
    observed = [row[3][3] for seq in records for row in seq]
    original = decode(data['base/-1'],512)
    check(all([a,p.flag(ev),list(ev.variants(a))]==obs
              for (a,ev),obs in zip(original,observed,strict=True)))
    counts = defaultdict(Counter)
    for name,raw in data.items():
        rows = decode(raw,512)
        fault,pos = name.split('/')
        position = int(pos)
        for k,method in enumerate(p.NAMES):
            totals = counts[f'{name}/{method}']
            alerts = set()
            for j,(x,prior) in enumerate(zip(variant(rows,k),variant(original,k),strict=True)):
                if position>=0 and j%4<=position:
                    check(x==prior)
                if not x&1:
                    alerts.add(j//4)
                totals.update(n=1,correct=int(x==1),wrong=int(not x&1),changed=int(x!=prior),
                              added=int(bool(prior&1) and not x&1),ambiguous=int(x.bit_count()>1))
            totals.update(tasks=128,alarm=len(alerts))
    check(data['base/-1']==data['pair/-1'] and data['absent/-1']==data['tie/-1'])
    for j in range(4):
        check(data[f'wrong/{j}']==data[f'shared/{j}'])
    return counts


def audit(root):
    check(digest(HERE/'sealed204b.json')==CAPTURE and digest(HERE/'sealed204.json')==SEAL)
    doc = c.read('sealed204b')
    check(doc['pins']==trial.pins())
    prior = c.read('sealed204')['records']
    cells = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(Counter)
    for i,rec in enumerate(p.archives.m.source(root)):
        refs = b.reference(rec)
        first = b.firsts(rec,refs)
        pairs,_ = b.groups(refs)
        n = len(refs)
        for mode in MODES:
            flags,base,*_ = prior.pop(f'{mode}/{i}')
            original = decode((base,flags),n)
            for fault in trial.TRIALS:
                label = mode+'/'+fault
                raw,meta = doc['answers'].pop(f'{mode}/{i}/{fault}')
                counts[label].update(meta)
                rows = decode(raw,n)
                if fault=='base':
                    check(rows==original)
                for k,method in enumerate(p.NAMES):
                    table = cells[f'{label}/{method}']
                    preds = variant(rows,k)
                    for j,(x,prior_x) in enumerate(zip(preds,variant(original,k),strict=True)):
                        q = refs[j][3]
                        truth = 1<<q
                        for metric in ('all',f'q{q}',*([f'first_q{q}'] if j in first else [])):
                            table[metric].update(n=1,correct=int(x==truth),excluded=int(not x&truth),
                                changed=int(x!=prior_x),extra=int(bool(prior_x&truth) and not x&truth),
                                restored=int(not prior_x&truth and bool(x&truth)))
                    for phase,left,right,_ in pairs:
                        for metric in ('pairs',f'pair_q{phase}'):
                            table[metric].update(n=1,correct=int(preds[left]==1 and preds[right]==1<<phase))
    check(not doc['answers'] and not prior)
    for table in cells.values():
        table['gates'] = [int(5*s['correct']>=4*s['n']>0 and 20*s['excluded']<=s['n'])
                          for s in (table[f'q{k}'] for k in range(6))]
    rows = list(limits.archive(root))
    older = [(o,2,0) for o in limits.controls(False)]
    extra = [(o,3,0) for o in measured_keys()]
    bounds = c.read('bounds204')
    for j,key in enumerate(('full','short')):
        result = limits.assess(limits.cells(rows+older+extra,j))
        check(pack(result)==pack(bounds['results'][key]['both']))
    return dict(seal=CAPTURE,local=local(doc['local']),channels=counts,counts=cells,
                measured_views_equal=512,live_delivery=None,external_incidents=None)


if __name__=='__main__':
    save('score204b',audit(Path(sys.argv[1])),sys.argv[2:])
