"""One local, inline diagnostic and two untreated executions per 247C task."""
from collections import Counter
import json
from pathlib import Path
from statistics import median
import sys
from time import perf_counter_ns as now

import timing262b as old
from timing262b import HERE, Intake, COUNT, LIMIT, check, book, model_and_rules

DEST = HERE/'timing262d.json'
CONTROL = old.DEST
PREVIOUS = 'c2e084d2915010b7417500fde6c388ed6e1996afd0f715c417cb018864c7bcfb'
ORDER = ('before','inline','after')


def pins():
    previous = CONTROL.read_bytes().replace(b'\r\n',b'\n')
    check(book.digest(previous)==PREVIOUS)
    src = json.loads(previous)['pins']
    running = old.pins()
    check(all(running.get(name)==digest for name,digest in src.items()))
    return {f.name:book.digest(f.read_bytes().replace(b'\r\n',b'\n'))
            for f in (HERE/'PLAN262D.md', Path(__file__), CONTROL)}


def execute(order,waits,mode,model,rules,counts):
    begin = now()
    adapter = Intake(model,rules) if mode=='inline' else None
    job = book.Message(order,0)
    opening = []
    period = 0
    while True:
        opening_at = now()
        if adapter is not None:
            adapter.begin('open',opening_at)
        ledger = book.issue_book(order) if period>=waits else None
        code = 409 if ledger is None else 200
        closed = now()
        if adapter is not None:
            adapter.close(code,closed)
        opening.append([opening_at,closed,code])
        if ledger is not None:
            break
        period += 1
    mask = issued = applied = None
    start = now()
    if adapter is not None:
        mask = adapter.begin('read',start)
        issued = now()
        check(type(mask) is int and 1<=mask<=63)
        counts[mask] += 1
        applied = now()
    section = job.request.sections[job.position]
    values = ledger[section]
    row = (order.cycle,job.position,section,len(values),sum(values))
    end = now()
    if adapter is not None:
        adapter.close(200,end)
    finished = now()
    return dict(order=order.number,mode=mode,begin=begin,opening=opening,start=start,
                mask=mask,issued=issued,applied=applied,end=end,finished=finished,
                row=list(row),values=list(values))


def capture():
    clock = old.clock()
    model,rules = model_and_rules()
    lock = pins()
    counts = [0]*64
    runs = []
    for no,(family,waits,length,cycles) in enumerate(book.design(),1):
        order = book.permitted(no,family,length,cycles)[0]
        runs.append([execute(order,waits,mode,model,rules,counts) for mode in ORDER])
    check(pins()==lock)
    return dict(pins=lock,clock=clock,python=list(sys.version_info[:3]),runs=runs,
                counts=counts,corporate=None)


def validate_task(row,mode,old_row,no,waits,first_section,previous,model,rules):
    check(row['order']==no==old_row['order'] and row['mode']==mode)
    check(previous<=row['begin'] and row['begin']<=row['start']<=row['end']<=row['finished'])
    check(len(row['opening'])==waits+1)
    adapter = Intake(model,rules) if mode=='inline' else None
    before = row['begin']
    for j,(at,done,code) in enumerate(row['opening']):
        check(before<=at<=done and (adapter is None or j==0 or before<at))
        check(code==(409 if j<waits else 200))
        if adapter is not None:
            adapter.begin('open',at)
            adapter.close(code,done)
        before = done
    check(before<=row['start'])
    if adapter is not None:
        check(before<row['start']<=row['issued']<=row['applied']<=row['end'])
        check(type(row['mask']) is int and row['mask']==adapter.begin('read',row['start']))
        adapter.close(200,row['end'])
    else:
        check(row['issued'] is None and row['applied'] is None and row['mask'] is None)
    # Derive the eight terms and their arithmetic sum without the book generator.
    initial = 1000*no+100+20*first_section
    check(old_row['values']==row['values']==[initial+2*i for i in range(8)])
    check(old_row['row']==row['row']==[1,0,first_section,8,8*(initial+7)])
    return row['finished']


def validate(data):
    check(data['pins']==pins() and data['corporate'] is None)
    model,rules = model_and_rules()
    original = json.loads(CONTROL.read_bytes())['rows']
    counts = [0]*64
    previous = 0
    for i,(design,triple,old_row) in enumerate(zip(book.design(),data['runs'],original,strict=True),1):
        family,waits,length,cycles = design
        order = book.permitted(i,family,length,cycles)[0]
        for mode,r in zip(ORDER,triple,strict=True):
            previous = validate_task(r,mode,old_row,i,waits,order.sections[0],previous,model,rules)
        counts[triple[1]['mask']] += 1
    check(counts==data['counts'] and sum(counts)==COUNT)
    return original


def compare(triple):
    left,r,right = triple
    correct = r['mask']==1
    counts = Counter(n=1)
    counts['correct' if correct else 'ambiguous_kept' if r['mask']&1 else 'excluded'] += 1
    counts['before_own_end'] += int(r['applied']<r['end'])
    for name,key in (('read','start'),('task','begin')):
        before = left['end']-left[key]
        after = right['end']-right[key]
        for action in ('issued','applied'):
            delay = r[action]-r[key]
            for ref,cut in (('before',before),('after',after),('both',min(before,after))):
                ok = 0<=delay<min(cut,LIMIT)
                k = name+'_'+action+'_'+ref
                counts[k] += int(ok)
                counts['correct_'+k] += int(ok and correct)
    return counts


def costs(rows):
    a,b,c = zip(*rows,strict=True)
    total = sum(a)+sum(c)
    return dict(median=[median(col) for col in (a,b,c)],sum=[sum(col) for col in (a,b,c)],
                zero=[col.count(0) for col in (a,b,c)],
                factor=2*sum(b)/total if total else None,
                median_added=median(y-(x+z)/2 for x,y,z in rows))


def verify(data):
    original = validate(data)
    groups = {key:Counter() for key in ('all',*map(str,range(5)))}
    times = {}
    runs = data['runs']
    for triple,prev in zip(runs,original,strict=True):
        report = compare(triple)
        r = triple[1]
        report['same_mask_as_262b'] += int(r['mask']==prev['mask'])
        for key in ('all',str(len(r['opening'])-1)):
            groups[key].update(report)
    for name,start,end in (('read','start','end'),('task','begin','end'),
                           ('total','begin','finished')):
        times[name] = costs([[r[end]-r[start] for r in triple] for triple in runs])
    for key in ('start','begin'):
        for event in ('issued','applied'):
            delays = [r[event]-r[key] for _,r,_ in runs]
            times[key+'_'+event] = [min(delays),median(delays),max(delays)]
    return dict(groups=groups,ns=times)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    if sys.argv[1:]:
        check(not DEST.exists())
        trial = capture()
        validate(trial)
        with DEST.open('xb') as f:
            f.write(book.pack(trial))
    print(json.dumps(verify(json.loads(DEST.read_bytes())),sort_keys=True))
