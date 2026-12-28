"""Finite-prefix projection vs independent local arithmetic controls."""
from collections import Counter
import json
from pathlib import Path
import sys
from time import perf_counter_ns as now
import timing262d as d
from timing262d import book,old,HERE,check,model_and_rules,ORDER,COUNT
import phase_request_first_projection as worker
from phase_request_first_projection import FirstRead,CATALOG,DEPTH,GAP,ALL

DEST = HERE/'timing262e.json'


def pins():
    paths = (Path(__file__),Path(d.__file__),HERE/'PLAN262E.md',Path(worker.__file__),d.DEST)
    return d.pins() | {f.name:book.digest(f.read_bytes().replace(b'\r\n',b'\n')) for f in paths}


def equivalence(model,rules,table):
    total = 0
    for i in range(DEPTH):
        for steps in ((3,),(GAP,),(GAP//2,5,GAP//3,11)):
            obs = FirstRead(table,steps)
            trace = []
            at = 0
            for j in range(i+1):
                at += steps[j%len(steps)]
                event = at,at+1,200 if j==i else 409
                obs.closed(steps,*event)
                trace.append(event)
            read = at+steps[(i+1)%len(steps)]
            mask = worker.project(model,rules,trace,read)
            check(mask==table[i]==obs.first(steps,read,CATALOG))
            total += 1
    return total


def execute(order,waits,mode,table,counts):
    begin = now()
    obs = FirstRead(table,order) if mode=='inline' else None
    job = book.Message(order,0)
    opening = []
    period = 0
    while True:
        opening_at = now()
        ledger = book.issue_book(order) if period>=waits else None
        code = 409 if ledger is None else 200
        closed = now()
        if obs is not None:
            obs.closed(order,opening_at,closed,code)
        opening.append([opening_at,closed,code])
        if ledger is not None:
            break
        period += 1
    mask = issued = applied = None
    start = now()
    if obs is not None:
        mask = obs.first(order,start,CATALOG)
        issued = now()
        check(type(mask) is int and 1<=mask<=63)
        counts[mask] += 1
        applied = now()
    section = job.request.sections[job.position]
    values = ledger[section]
    row = (order.cycle,job.position,section,len(values),sum(values))
    end = now()
    finished = now()
    return dict(order=order.number,mode=mode,begin=begin,opening=opening,start=start,
                mask=mask,issued=issued,applied=applied,end=end,finished=finished,
                row=list(row),values=list(values))


def capture():
    lock = pins()
    clock = old.clock()
    model,rules = model_and_rules()
    start = now()
    table = worker.compile_first(model,rules)
    built = now()
    equal = equivalence(model,rules,table)
    counts = [0]*64
    runs = []
    for no,(family,waits,length,cycles) in enumerate(book.design(),1):
        order = book.permitted(no,family,length,cycles)[0]
        runs.append([execute(order,waits,m,table,counts) for m in ORDER])
    check(pins()==lock)
    return dict(clock=clock,pins=lock,build=[start,built],projection=list(table),
                tests=equal,counts=counts,runs=runs,corporate=None,python=list(sys.version_info[:3]))


def verify(data):
    check(data['pins']==pins() and data['corporate'] is None)
    model,rules = model_and_rules()
    table = worker.compile_first(model,rules)
    check(list(table)==data['projection'] and equivalence(model,rules,table)==data['tests'])
    a,b = data['build']
    check(0<=a<b)
    old_rows = json.loads(old.DEST.read_bytes())['rows']
    counts,stats = [0]*64,Counter()
    previous = b
    for i,(design,triple,old_row) in enumerate(zip(book.design(),data['runs'],old_rows,strict=True),1):
        family,waits,length,cycles = design
        order = book.permitted(i,family,length,cycles)[0]
        for mode,r in zip(ORDER,triple,strict=True):
            if mode!='inline':
                previous = d.validate_task(r,mode,old_row,i,waits,order.sections[0],previous,model,rules)
                continue
            # Reuse structural and arithmetic checks with no counter attached.
            previous = d.validate_task(dict(r,mode='before',issued=None,applied=None,mask=None),
                                       'before',old_row,i,waits,order.sections[0],previous,model,rules)
            check(r['mode']==mode and r['start']<=r['issued']<=r['applied']<=r['end'])
            obs = FirstRead(table,order)
            last = -1
            ok = True
            for j,(at,end,code) in enumerate(r['opening']):
                obs.closed(order,at,end,code)
                ok &= at>last and (not j or at-r['opening'][j-1][0]<=GAP)
                last = end
            ok &= last<r['start']<=r['opening'][-1][0]+GAP
            expected = worker.project(model,rules,r['opening'],r['start']) if ok else ALL
            check(obs.first(order,r['start'],CATALOG)==expected==r['mask'])
            counts[expected] += 1
            stats['unresolved_clock'] += int(not ok)
            stats['same_as_original'] += int(expected==old_row['mask'])
        stats.update(d.compare(triple))
    check(counts==data['counts'] and sum(counts)==COUNT)
    times = {}
    for key in ('start','begin'):
        times[key] = d.costs([[r['end']-r[key] for r in group] for group in data['runs']])
        for step in ('issued','applied'):
            vals = [r[step]-r[key] for _,r,_ in data['runs']]
            times[key+'_'+step] = [min(vals),d.median(vals),max(vals)]
    return dict(counts=stats,times=times,setup_ns=b-a,all_ns=b-a+times['begin']['sum'][1])


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--precheck'],['--record']))
    if sys.argv[1:]==['--precheck']:
        m,r = model_and_rules()
        print(equivalence(m,r,worker.compile_first(m,r)))
    else:
        if sys.argv[1:]:
            check(not DEST.exists())
            data = capture()
            with DEST.open('xb') as f:
                f.write(book.pack(data))
        print(json.dumps(verify(json.loads(DEST.read_bytes())),sort_keys=True))
