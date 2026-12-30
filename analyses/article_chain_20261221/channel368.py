"""Time the source and executor separately. Never issue a protective action."""
import asyncio
from collections import Counter, defaultdict
from itertools import permutations
import json
from pathlib import Path
from random import Random
from secrets import token_bytes
import subprocess
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from equality368 import setup
from phase_request_channel import Preview, Channel, Waiter
from waiter367 import PAGES, selected, inputs, schedule, digest, require, direct
from check367 import timelines, references, percentiles

ARMS = ('control','intake','preview','channel')
FIELDS = ('n','exact','excluded','wrong_owner','before_read','before_end','possible')
TOTAL = sum(i % 251 for i in range(4096))


async def run(model, lines, order, arm, factory=None):
    loop = asyncio.get_running_loop()
    if factory is None and arm!='control':
        factory = {'intake':Waiter,'preview':Preview,'channel':Channel}[arm]
    w = factory(model) if factory else None
    early = arm not in ('control','intake')
    queues = [asyncio.Queue() for v in lines]
    receipts = [[] for v in lines]
    observed = []

    async def client(queue, commands, received):
        for op, _ in commands:
            start = now()
            if early:
                reply, forecast = w.publish(*op)
            else:
                reply = w.accept(*op) if w else loop.create_future()
                forecast = None
            queue.put_nowait((op, reply, forecast))
            admitted = now()
            stamp, page, code = await reply
            end = now()
            issued = None if forecast is None else (
                caller.get(forecast.task), forecast.number, forecast.mask)
            received.append((stamp,start,admitted,end,sum(page),code,issued))

    tasks = [asyncio.create_task(client(*parts))
             for parts in zip(queues,lines,receipts,strict=True)]
    caller = {t:i for i,t in enumerate(tasks)}
    if w:
        for t in tasks:
            w.register(t)
    first = now()
    for ordinal,(slots,swap) in enumerate(order):
        batch = {s:await queues[s].get() for s in slots}
        for s in slots:
            dest = 1-s if swap else s
            op, _, wrong = batch[s]
            reply = batch[dest][1]
            arrival = now()
            decision = w.inspect(reply,*op) if w else None
            if decision is not None:
                owner, rank, mask = caller.get(decision.task), decision.number, decision.mask
            else:
                owner = rank = mask = None
            ready = now()
            source = PAGES[op[1]]
            read = now()
            page = bytes(source)
            stamp = token_bytes(12).hex()
            code = lines[dest][ordinal][1]
            value = (stamp,page,code)
            if w:
                # A rejected channel cannot teach, and is never forced through.
                # All scheduled swaps use an identical operation. Unexpected
                # cancellation or rejection is a technical failure of this run.
                require(decision is not None)
                w.deliver(reply,decision,value,status=code)
            else:
                reply.set_result(value)
            stale = None if wrong is None else (caller.get(wrong.task),wrong.number,wrong.mask)
            observed.append((stamp,s,ordinal,arrival,ready,read,owner,rank,mask,stale))
    await asyncio.gather(*tasks)
    last = now()
    counters = Counter()
    if isinstance(w, Channel):
        for t in tasks:
            counters.update(w._lanes[t].cursor.counts)
    if w:
        for t in tasks:
            w.close(t)
    return observed, receipts, last-first, dict(counters)


def join(log, lines, order):
    """Match the post-read random key exactly once. Never infer ownership
    from the schedule and never reject a forecast for the wrong caller."""
    events, receipts, duration, counters = log
    clients = {}
    for k,line in enumerate(receipts):
        require(len(line)==len(lines[k]))
        for i,(stamp,start,admitted,end,total,status,early) in enumerate(line):
            require(total==TOTAL and status==lines[k][i][1] and stamp not in clients)
            clients[stamp] = (k,i,start,admitted,end,early)
    result = {}
    places = set()
    for stamp,s,n,arrival,ready,read,owner,rank,mask,stale in events:
        k,i,start,admitted,end,early = clients.pop(stamp)
        require(n==i and (s,i) not in places and (k,i) not in result)
        require(lines[k][i][0]==lines[s][i][0])
        require((k!=s)==order[i][1])
        require(start<=admitted<=arrival<=ready<=read<end)
        result[k,i] = (start,admitted,arrival,ready,read,end,early,(owner,rank,mask),s,stale)
        places.add((s,i))
    require(not clients and len(result)==sum(map(len,lines)))
    return result


def collect(j,rec,arms,models,factories=None):
    flip = int(bool(rec['scenario']) and j%2)
    lines = inputs(rec,flip)
    order = schedule(lines,j)
    live = {}
    for arm in arms:
        factory = factories.get(arm) if factories else None
        live[arm] = asyncio.run(run(models[arm],lines,order,arm,factory))
    reference = direct(models['intake'],lines,'full',0)
    for arm in arms:
        evidence = join(live[arm],lines,order)
        if arm=='control':
            continue
        for (k,i),event in evidence.items():
            for value in (event[6],event[7]):
                if value is not None and value[:2]==(k,i):
                    require(value[2]==reference[k][i])
    return dict(order=arms,live=live,flip=flip)


def commit(rows,timing,filename='seal368.json'):
    path = HERE/filename
    require(not path.exists())
    program = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    seal = dict(program=program,observations=digest(rows),blocks=len(rows),**timing)
    print(json.dumps(seal),flush=True)
    for _ in range(1800):
        if path.exists():
            doc = subprocess.run(['git','show','HEAD:./'+filename],cwd=HERE,capture_output=True)
            if doc.returncode==0 and json.loads(doc.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    require(digest(rows)==seal['observations'])
    return seal


def assess(prediction, actual, q, at, start, read, end, room, end_room):
    correct = prediction is not None and prediction[:2]==actual
    mask = prediction[2] if prediction is not None else None
    content = mask==1<<q
    exact = int(correct and content)
    possible = int(start<=at<read and at-start<room)
    return dict(n=1,exact=exact,wrong_owner=int(not correct),mask_only=int(content),
                excluded=int(mask is not None and not mask & (1<<q)),
                possible=possible,before_read=possible*exact,
                before_end=exact*int(start<=at<end and at-start<end_room),
                own=exact*int(start<=at<read and at-start<250_000_000))


def score(rows, data, arms=ARMS, arrival_bound=False):
    times = timelines(data)
    blocks, paired, live = (defaultdict(Counter) for _ in range(3))
    clocks = defaultdict(list)
    totals = Counter()
    records = []
    for j,(row,rec) in enumerate(zip(rows,data,strict=True)):
        lines = inputs(rec,row['flip'])
        group = 'paired' if len(lines)>1 else 'single'
        order = schedule(lines,j)
        truth,pairs = references(rec,row['flip'],lines,times[rec['id']],False)
        outputs = {arm:join(row['live'][arm],lines,order) for arm in arms}
        control = outputs['control']
        totals.update(blocks=1,calls=len(truth),pairs=len(pairs),unknown=rec['miss'])
        totals.update(row['live']['channel'][3])
        record = dict(index=j,group=group,arms={})
        for arm in arms:
            events = outputs[arm]
            pos = row['order'].index(arm)
            blocks[arm].update(n=1,first=int(pos==0))
            duration = row['live'][arm][2]
            clocks[arm+'/block'].append(duration)
            stats = defaultdict(lambda:defaultdict(Counter))
            flags = defaultdict(dict)
            record['arms'][arm] = dict(block=duration,phases={})
            for pair,(q,tags) in truth.items():
                k,i = pair
                start,admit,arrival,ready,read,end,early,executor,s,stale = events[pair]
                base = control[pair]
                require(base[8]==s)
                if i:
                    gap=start-events[k,i-1][5]
                    require(gap>=0)
                    clocks[arm+'/gap'].append(gap)
                for tag,n in [('read',read-start),('admit',admit-start),('end',end-start),
                              ('arrival',arrival-start),('ready',ready-start)]:
                    clocks[arm+'/'+tag].append(n)
                if arm=='control':
                    continue
                room = min(base[4]-base[0],250_000_000)
                end_room = min(base[5]-base[0],250_000_000)
                views = [('executor',executor,ready)]
                if arm!='intake':
                    views += [('admit',early,admit), ('stale',stale,events[s,i][1])]
                for view,value,at in views:
                    key = arm+'/'+view
                    d=assess(value,pair,q,at,start,read,end,room,end_room)
                    if arrival_bound:
                        d['arrival_bound'] = int(arrival-start < room)
                    flags[key][pair] = d
                    stats[key][q].update(d)
                    for tag in tags+['slot'+str(pos),'reassigned' if k!=s else 'stable']:
                        live[key+'/'+group+'/'+tag].update(d)
            for key,local in stats.items():
                recstats=blocks[key+'/'+group]
                good = all(20*v['excluded']<=v['n'] for v in local.values())
                passed = good and all(5*v['before_read']>=4*v['n'] for v in local.values())
                recstats.update(n=1,six=int(len(local)==6),passed=int(passed),
                                pass_six=int(passed and len(local)==6),
                                content=int(good and all(5*v['exact']>=4*v['n'] for v in local.values())))
                record['arms'][arm]['phases'][key.split('/')[1]]={
                    str(q):[counts[t] for t in FIELDS] for q,counts in local.items()}
                for left,right in pairs:
                    paired[key].update(n=1,**{m:int(flags[key][left][m] and flags[key][right][m])
                        for m in ('exact','before_read','before_end','possible','arrival_bound')
                        if m in flags[key][left]})
        records.append(record)
    require(totals['hit']+totals['fallback']==totals['calls'])
    require(all(blocks[arm]['first']==6 for arm in arms))
    require(totals['pairs']==2432 and totals['calls']==19795)
    return dict(totals=totals,blocks=dict(blocks),live=dict(live),paired=dict(paired),
                durations_ns={k:percentiles(v) for k,v in clocks.items()},
                fields=FIELDS,records=records)


if __name__=='__main__':
    source,compiled,prepared,timing = setup()
    require(len(prepared.rows)==json.loads((HERE/'equality368.json').read_bytes())['states'])
    plans = list(permutations(ARMS))
    Random(368_018).shuffle(plans)
    data = list(selected())
    require(len(data)==len(plans)==24)
    models = dict(control=None,intake=compiled,preview=compiled,channel=prepared)
    rows = [collect(j,rec,plans[j],models) for j,rec in enumerate(data)]
    seal = commit(rows,timing)
    result = score(rows,data)
    with (HERE/'results368.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print(result['totals'],result['live']['channel/admit/paired/all'])
