"""Reconcile local response masks with independent sums and paired deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture193b as capture
from verify193 import records, checksum_map, numbers
from score193 import ROOT, check, digest, validate, stat, LIMIT

PIN = '9de1023a29b6454e2eb85056b0f6c3495130315643b7255df2521805115b9128'
FOLDER = ROOT/'local193'
LABELS = ROOT/'buffer193'


def load():
    validate(LABELS)
    seal = FOLDER/'seal.json'
    check(digest(seal)==PIN)
    info = json.loads(seal.read_bytes())
    check(not info['smoke'] and info['sessions']==1296 and info['pins']==capture.pins())
    for name in ('times','labels'):
        check(digest(FOLDER/(name+'.jsonl'))==info[name])
    jobs = records(FOLDER,'labels',10)
    calls = records(FOLDER,'times',5)
    check(jobs.keys()==calls.keys() and len(jobs)==5184)
    past = records(LABELS,'input',10)
    check(not jobs.keys() & past.keys())
    check(sorted(jobs.values())==sorted(row for row in past.values() if row[3]==128))
    roster = [(list(item[1:]),order) for group,order in capture.schedule(False) for item in group]
    check(roster==[(row,calls[k][0]) for k,row in jobs.items()])
    return jobs,calls


def verify(job,arms):
    sid,lane,pos,n,fault,p,q,x,y = job
    order,*data = arms
    check(numbers(order,3) and sorted(order)==[0,1,2])
    expected = q if q or not fault else (3,5)[p]
    claimed = 1<<expected
    for i,run in enumerate(data):
        check(type(run) is list and len(run)==12)
        prep,start,seen,issued,received,applied,use,end,origin,slots,masks,total = run
        check(numbers([prep,start,seen,use,end,total],6) and prep<=start<=seen<=use<=end)
        for bits in (origin,slots):
            check(numbers(bits,2) and set(bits)<={0,1})
        actual = checksum_map(n).get(total)
        check(actual==(p ^ int(expected==3),p ^ int(expected==5))
              and origin==[x,y] and tuple(a^b for a,b in zip(origin,slots))==actual)
        if i:
            check(numbers(run[3:6],3) and seen<=issued<=received<=applied<=use)
            projected = claimed if start < seen < start+LIMIT else 63
            check(numbers(masks,2) and masks==[projected,projected|1])
        else:
            check([issued,received,applied,masks]==[None]*4)
    check(all(data[a][7]<=data[b][0] for a,b in zip(order,order[1:])))


def in_time(control,arm,*,next_page=False,preparation=False,margin=0):
    boundary = 6 if next_page else 7
    start = arm[0] if preparation else arm[1]
    elapsed = arm[5]-start
    return (arm[5] > arm[1]+2*margin and arm[5]+2*margin<arm[boundary]
            and elapsed+2*margin<LIMIT
            and elapsed+4*margin < control[boundary]-control[1])


def results():
    jobs,calls = load()
    index = {tuple(row[:3]): k for k,row in jobs.items()}
    tab = defaultdict(Counter)
    paired = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    ranks = Counter()
    cells = defaultdict(dict)
    for k,row in jobs.items():
        sid,lane,pos,n,fault,p,q,x,y = row
        verify(row,calls[k])
        order,plain,full,pre = calls[k]
        other = tuple(jobs[index[sid,u,v]][6] for u in (0,1) for v in (0,1)
                      if (u,v)!=(lane,pos))
        if pos:
            prev = jobs[index[sid,lane,0]][6]
            for arm,execution in enumerate(calls[k][1:]):
                check(calls[index[sid,lane,0]][arm+1][7]<=execution[0])
        base = 'error' if fault else 'clean'
        ranks[base+'/'+''.join(map(str,order))]+=1
        check(plain[8:10]==full[8:10]==pre[8:10] and full[10]==pre[10])
        for name,arm in [('full',full),('prepared',pre)]:
            prefix = base+'/'+name
            ordinal = order.index(1 if name=='full' else 2)
            elapsed = arm[5]-arm[1]
            durations = dict(preparation=arm[1]-arm[0], issue=arm[3]-arm[2],
                             delivery=arm[4]-arm[3], apply=arm[5]-arm[4],
                             total=elapsed, paired_end=plain[7]-plain[1],
                             paired_next=plain[6]-plain[1], end=arm[7]-arm[1],
                             extra=arm[7]-arm[1]-(plain[7]-plain[1]),
                             extra_with_prep=arm[7]-arm[0]-(plain[7]-plain[1]))
            for label,value in durations.items():
                times[prefix][label].append(value)
            ok = in_time(plain,arm)
            soon = in_time(plain,arm,next_page=True)
            correct = arm[10][0]==1<<q
            counts = dict(n=1, correct=correct, excluded=not (arm[10][0]>>q & 1),
                          timely_correct=correct and ok,
                          timely_excluded=not (arm[10][0] & (1<<q)) and ok,
                          cautious_correct=arm[10][1]==1<<q and ok,
                          cautious_excluded=not (arm[10][1]>>q & 1),
                          before_next=correct and soon,
                          with_prep=correct and in_time(plain,arm,preparation=True),
                          strict=correct and in_time(plain,arm,margin=100),
                          strict_next=correct and in_time(plain,arm,next_page=True,margin=100),
                          strict_with_prep=correct and in_time(plain,arm,margin=100,preparation=True),
                          next_with_prep=correct and in_time(plain,arm,next_page=True,preparation=True))
            groups = ['all','q'+str(q),'position'+str(pos),
                      'earlier' if ordinal<order.index(0) else 'later']
            if pos:
                groups.extend([f'q{prev}>q{q}','changed' if prev!=q else 'unchanged'])
            for group in groups:
                tab[prefix+'/'+group].update(counts)
            key = prefix,lane,pos,p,x,y,other
            check(q not in cells[key])
            cells[key][q]=counts
    for (prefix,*_),members in cells.items():
        check(set(members)=={0,3,5})
        for q in (3,5):
            both = {metric:int(members[q][metric] and members[0][metric]) for metric in
                    ('timely_correct','strict','with_prep','before_next','strict_next','strict_with_prep')}
            paired[prefix+'/q0:q'+str(q)].update(n=1,**both)
    for c in tab.values():
        c['pass_timely'] = int(5*c['timely_correct']>=4*c['n'])
        c['pass_errors'] = int(20*c['excluded']<=c['n'])
    return dict(by_group=tab,pairs=paired,order_counts=ranks,seal=PIN,
                duration_ns={g:{k:stat(v) for k,v in row.items()} for g,row in times.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    report = results()
    out = ROOT/'score193b.json'
    body = json.dumps(report,indent=2,sort_keys=True)+'\n'
    if sys.argv[1:]:
        with out.open('x',encoding='utf8',newline='\n') as f:
            f.write(body)
    else:
        check(out.read_text(encoding='utf8')==body)
    for key,c in sorted(report['by_group'].items()):
        if key.split('/')[-1] in ('q0','q3','q5','changed','all'):
            print(key,*[c[k] for k in ('n','timely_correct','strict','with_prep',
                                      'before_next','excluded','cautious_correct')])
