"""Two clients, changing programmes and direct consumption in one local loop.
The service only copies fabricated data. There is no network or filesystem I/O.
"""
import asyncio
import json
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture413b as prev
from capture413b import (require, fit, train, Kernel, ResponseBranches, Completion,
                         Tracker, variants, commit, digest, verify_or_write)
from phase_enrolment414 import Enrolment, sensitivity, evidence

ARMS = ('raw','anonymous','bound','loss_anonymous','loss_bound','probe')
KINDS = ('different','identical','shared')
NAMES = ('check','inventory','compare','edge','other_queue','object')
# Synthetic input symbols only. No transport, session or security operation.
FINAL = ('','D','O','C','H','R')
FIRST = ('','GXD','GDXD','GDXOO','GDXOOCC','GDXOOCCHJ')
SECOND = ('','GO','G','GO','GOC','GOCHJ')


def projection(n,x):
    if n==0:
        return x[0]==x[1]==x[2]
    if n==1:
        return x[0],x[1]
    if n==2:
        return x[2] <= x[3]
    if n==3:
        return x[1],x[4]
    if n==4:
        return 2*x[0]+x[5]
    return bytes(x[4:8])


def prepare(n, branch):
    # Pure, locally authored transforms only. A divergent path may depend
    # jointly on inputs that are never changed together by the two probes.
    def use(x):
        selected = n
        if branch==1 and not (x[8] or x[9]):
            selected = (n+1)%6
        if branch==2 and (x[6]==x[7] or not x[8] or x[9]):
            selected = (n+1)%6
        return selected, projection(selected,x)
    return use


def fixtures():
    random = Random(414)
    out = []
    for q in range(1,6):
        for kind in KINDS:
            for j in range(12):
                side = j%2
                series = []
                for i in range(2):
                    pattern = FIRST[q] if i==side or kind!='different' else SECOND[q]
                    if (j//2)%2:
                        pattern = 'G'+pattern
                    codes = [404 if x=='X' else 401 if x=='O' and
                             i0+1<len(pattern) and pattern[i0+1]=='O' else 200
                             for i0,x in enumerate(pattern)]
                    series.append((pattern,codes))
                transforms = [q if i==side or kind=='shared' else 0 for i in range(2)]
                block = dict(kind=kind,series=series,op=FINAL[q],transform=transforms,
                             branch=(j//2)%3, order=random.randrange(2),
                             delegated=bool(j//6), concurrent=bool((j+1)//2%2),
                             slow=random.randrange(2), shift=random.randrange(32))
                x = [random.randrange(2) for _ in range(7)]
                x.extend([1-x[6],1,0])
                block['payload'] = bytes(x)+bytes(4086)
                arms = list(ARMS)
                random.shuffle(arms)
                out.append((block,arms,(side,q)))
    random.shuffle(out)
    return out


class Blind:
    """The serving side does not receive a line number before completion."""

    def __init__(self,kernel,graphs):
        s = Completion(kernel, timed=True)
        s.profiles = Tracker(graphs), Tracker(graphs)
        self.stream = s

    def issue(self,t,method,op):
        s = self.stream
        v = s.issue_at(t,method,op)
        return variants(v.joint,v.local,s.proposals[0],s.profiles)[2]

    def observe(self,t,enter,code):
        self.stream.observe(code, occurred=t, elapsed=t-enter)

    def returned(self,t,slot,code,start):
        self.stream.returned(t,slot,code,elapsed=t-start)


def apply_result(use,payload):
    # A local materialized result, checked independently after sealing.
    actual,value = use(tuple(payload[:10]))
    work = {k: [] for k in NAMES}
    work[NAMES[actual]].append(value)
    return [(k,int(v[0]) if type(v[0]) is bool else
             list(v[0]) if type(v[0]) in (tuple,bytes) else v[0])
            for k,v in work.items() if v]


async def play(b,arm,kernel,graphs,registry):
    bound = arm in ('bound','loss_bound','probe')
    blind = Blind(kernel,graphs) if 'anonymous' in arm else None
    loop = asyncio.get_running_loop()
    queue = asyncio.Queue()
    tasks, tokens = {}, {}
    sequence, completed = [], [0,0]
    run = [None,None]
    exits = [None,None]
    later = [None,None]
    marker_end = [None,None]
    total = sum(len(v[0])+1 for v in b['series'])
    ready = asyncio.Barrier(2)
    first, done = asyncio.Event(), asyncio.Event()
    code_index = 0

    async def continued(slot, marker, payload):
        if arm=='bound':
            await asyncio.sleep(.31)
        else:
            await asyncio.sleep(0)
        require(marker is marker_end[slot] and payload == b['payload'])
        later[slot] = now()

    async def client(slot):
        nonlocal code_index
        pattern,codes = b['series'][slot]
        use = prepare(b['transform'][slot],b['branch'])
        for j,op in enumerate(pattern+b['op']):
            last = j==len(pattern)
            if last:
                await ready.wait()
                if slot!=b['order']:
                    await (first if b['concurrent'] else done).wait()
            method = 'GET' if op in 'GDCRX' else 'POST'
            marker = object()
            start = now()
            if bound:
                ticket, plain, mask = registry.publish(method,op)
                published = now()
            else:
                ticket = loop.create_future()
            extra = None
            if arm=='probe' and last:
                probe = lambda row: use(row)[1]
                one = sensitivity(probe,0)
                two = sensitivity(probe,1)
                mechanism,safe = evidence(one,two)
                extra = [one,two,mechanism,safe,now()-start]
            code = 200 if last else codes[j]
            queue.put_nowait((ticket,marker,method,op,code))
            if last and slot==b['order']:
                first.set()
            found,payload,status,via = await ticket
            received = now()
            require(found is marker and payload==b['payload'] and status==code)
            observed = None if arm.startswith('loss') and (code_index+b['shift'])%32<4 else status
            code_index += 1
            if blind:
                blind.returned(received,slot,observed,start)
            if bound:
                require(via['group'] is tokens[slot] and via['mask']==mask and via['plain']==plain)
                registry.acknowledge(ticket,observed)
            completed[slot]+=1
            if last:
                if slot==b['order']:
                    done.set()
                record = dict(begin=start, read=via['read']-start, elapsed=received-start,
                              result=apply_result(use,payload), extra=extra)
                if blind:
                    record.update(prediction=via['answer'], issued=via['when']-start)
                if bound:
                    record.update(mask=mask,plain=plain,issued=published-start,
                                  checked=via['when']-start)
                run[slot] = record
                marker_end[slot] = marker
                record['boundary'] = now()
                if b['slow']==slot:
                    if b['delegated']:
                        if bound:
                            child = registry.spawn(continued,slot,marker,payload)
                        else:
                            child = loop.create_task(continued(slot,marker,payload))
                        tasks['child'] = child
                    else:
                        await continued(slot,marker,payload)
                exits[slot] = now()

    for i in (0,1):
        tasks[i] = loop.create_task(client(i))
        if bound:
            tokens[i] = registry.register(i,tasks[i])
    for n in range(total):
        ticket,marker,method,op,code = await queue.get()
        enter = now()
        visible = None if arm.startswith('loss') and (n+b['shift'])%32<4 else code
        info = {}
        if blind:
            t = now()
            answer = blind.issue(t,method,op)
            info.update(answer=answer,when=now())
        if bound:
            group,plain,mask = registry.inspect(ticket,method,op)
            info.update(group=group,plain=plain,mask=mask,when=now())
        read = now()
        copied = memoryview(b['payload']).tobytes()
        info['read'] = read
        if blind:
            blind.observe(t,enter,visible)
        reply = marker,copied,code,info
        if bound:
            registry.deliver(ticket,method,op,reply)
        else:
            ticket.set_result(reply)
        sequence.append((method,op,code))
    await asyncio.gather(tasks[0],tasks[1])
    if 'child' in tasks:
        await tasks['child']
    await asyncio.sleep(0)
    overlap = max(r['begin'] for r in run)<min(r['begin']+r['elapsed'] for r in run)
    for slot,rec in enumerate(run):
        rec.pop('begin')
        rec['overlap'] = overlap
        require(completed[slot]==len(b['series'][slot][0])+1)
        at = rec.pop('boundary')
        if bound:
            g = tokens[slot]
            registry.retire(slot,g)
            require(g.closed_ns>=exits[slot])
            rec.update(root=g.root_ns-at,closed=g.closed_ns-at)
        rec.update(exit=exits[slot]-at, resumed=None if later[slot] is None else later[slot]-at)
    require(queue.empty() and code_index==total)
    return run, sequence


async def collect():
    graphs,_ = prev.learn()
    source,table = fit()
    _,edges,_ = train()
    ref = json.loads((HERE/'seal413b.json').read_bytes())['summary']
    require(digest([sorted(g) for g in graphs])==ref['graphs'])
    require(digest([sorted((repr(k),v) for k,v in t.items()) for t in table])==
            json.loads((HERE/'seal369.json').read_bytes())['tables'])
    kernel = Kernel(ResponseBranches(source,table),edges)
    registry = Enrolment(kernel)
    rows, labels = [], []
    for b,arms,label in fixtures():
        runs, seq = {}, None
        for arm in arms:
            run, trace = await asyncio.wait_for(play(b,arm,kernel,graphs,registry),timeout=6)
            require(seq is None or seq==trace)
            seq = trace
            runs[arm] = run
        require(not registry.pending and not registry.groups and not registry.slots)
        rows.append(dict(kind=b['kind'],data=list(b['payload'][:10]),series=b['series'],
                         op=b['op'],branch=b['branch'],arms=arms,runs=runs,
                         delegated=b['delegated'],concurrent=b['concurrent'],
                         calls=len(seq),shift=b['shift']))
        labels.append(label)
        if len(rows)%30==0:
            print(len(rows),flush=True)
    return rows,labels


if __name__=='__main__':
    require(sys.version_info[:2]==(3,12) and not (HERE/'seal414.json').exists())
    rows,labels = asyncio.run(collect())
    commit(rows,dict(label_hash=digest(labels),cases=len(rows),
                     calls=sum(r['calls'] for r in rows)*len(ARMS)), 'seal414.json')
    from score414 import score
    result = score(rows,labels)
    verify_or_write('results414.json',result)
    print(result['all']['intake'])
