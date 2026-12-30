"""One local event loop. Only the aggregate and the pre-scoring seal leave memory."""
import asyncio
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
from random import Random
from secrets import token_bytes
import subprocess
import sys
import time
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from anonymous365 import a, require, safe, fit
from phase_request_waiter import Waiter

PAGES = {op: memoryview(bytes((i % 251 for i in range(4096)))) for op in 'GDCRXOHJ'}
ARMS = ('control','intake','prepare')
VIEWS = ('full','late','early','shift','joint','late_no_status','early_no_status',
         'shift_no_status','joint_no_status')


def selected():
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest()==a.PINS['r06.z'])
    pos = Counter()
    for rec in json.loads(zlib.decompress(raw)):
        if rec['split']=='held_out_test':
            key = rec['scenario'],rec['mode']
            pos[key] += 1
            if pos[key] in (1,18):
                yield rec
    require(len(pos)==12 and set(pos.values())=={18})


def inputs(rec, flip):
    lines = [[],[]]
    for row in rec['rows']:
        op = a.operation(row)
        lane = ('legit','agent').index(row[5]) ^ flip
        lines[lane].append((a.request(op),row[4]))
    require(all(lines) or (lines[0] and not lines[1]))
    return [v for v in lines if v]


def schedule(lines, j):
    rng = Random(367_000+j)
    out = []
    for i in range(max(map(len,lines))):
        lanes = [k for k,line in enumerate(lines) if i<len(line)]
        same = len(lanes)==2 and lines[0][i][0]==lines[1][i][0]
        rng.shuffle(lanes)
        out.append((tuple(lanes),bool(same and rng.getrandbits(1))))
    return out


def visibility(view, i, shift):
    lost = (i+shift)%32<4
    late_lost = (i+shift+16)%32<4
    key = view.split('_')[0]
    early = not (key in ('late','shift','joint') and lost)
    later = not (key in ('early','joint') and lost or key=='shift' and late_lost)
    return early,later,not (lost and view.endswith('no_status'))


async def run(model, lines, order, arm, view, offset):
    """Use one real executor. All jobs use identical client code."""
    w = None if arm=='control' else Waiter(model,prepare=arm=='prepare')
    slots = [asyncio.Queue() for _ in lines]
    receipts = [[] for _ in lines]
    forecasts = []
    loop = asyncio.get_running_loop()

    async def client(queue, requests, received):
        for i,(op,_) in enumerate(requests):
            early,_,_ = visibility(view,i,offset)
            start = now()
            reply = w.accept(*op,early=early) if w else loop.create_future()
            queue.put_nowait((op,reply))
            stamp,page,status = await reply
            end = now()
            received.append((stamp,start,end,sum(page),status))

    tasks = [asyncio.create_task(client(*parts)) for parts in zip(slots,lines,receipts,strict=True)]
    if w:
        for task in tasks:
            w.register(task)
    tasks_index = {task:k for k,task in enumerate(tasks)}
    source = None
    for i,(indices,swap) in enumerate(order):
        batch = {k:await slots[k].get() for k in indices}
        _,intake,known = visibility(view,i,offset)
        for k in indices:
            destination = 1-k if swap else k
            op, _ = batch[k]
            reply = batch[destination][1]
            decision = w.inspect(reply,*op,intake=intake) if w else None
            if w:
                require(decision is not None)
                predicted = tasks_index[decision.task]
                rank, mask = decision.number, decision.mask
            else:
                predicted = rank = mask = None
            ready = now()
            page_source = PAGES[op[1]]
            before_read = now()
            page = bytes(page_source)
            stamp = token_bytes(12).hex()
            # Status comes from the trace of the actual recipient after observation.
            status = lines[destination][i][1]
            value = (stamp,page,status)
            if w:
                w.deliver(reply,decision,value,status=status if known else None)
            else:
                reply.set_result(value)
            forecasts.append((stamp,predicted,rank,mask,ready,before_read,k,source))
            source = destination
    await asyncio.gather(*tasks)
    if w:
        for task in tasks:
            w.close(task)
    return forecasts,receipts


def direct(model, lines, view, offset):
    results = []
    for line in lines:
        s = model.stream()
        row = []
        for i,(op,status) in enumerate(line):
            early,intake,known = visibility(view,i,offset)
            if early or intake:
                row.append(s.issue(i,*op))
                s.finish(status if known else None)
            else:
                row.append(None)
        results.append(row)
    return results


def collect(model, j, rec, smoke):
    flip = int(bool(rec['scenario']) and j%2)
    lines = inputs(rec,flip)
    if smoke:
        lines = [line[:36] for line in lines]
    order = schedule(lines,j)
    offset = sha256(f'367/{j}'.encode()).digest()[0]
    arms = list(ARMS)
    Random(367_500+j).shuffle(arms)
    group = {}
    for arm in arms:
        group[arm] = asyncio.run(run(model,lines,order,arm,'full',offset))
    # These are integrity checks on forecasts and provenance. No phase references.
    checks = {}
    for view in VIEWS:
        expected = direct(model,lines,view,offset)
        check = [list(line) for line in expected]
        for arm in (('prepare','intake') if view=='full' else ('prepare',)):
            if view=='full':
                decisions,receipts = group[arm]
            else:
                decisions,receipts = asyncio.run(run(model,lines,order,arm,view,offset))
            paired = link(decisions,receipts,lines,order)
            observed = [[paired[k,i][0][3] for i in range(len(line))] for k,line in enumerate(lines)]
            require(observed==check)
        checks[view] = check
    return dict(order=arms,live=group,masks=checks,flip=flip,offset=offset)


def link(forecasts, receipts, lines, order):
    """Match the post-decision nonce to a separate client log, once only."""
    received = {}
    expected = sum(map(len,lines))
    total = sum(i % 251 for i in range(4096))
    for k,line in enumerate(receipts):
        require(len(line)==len(lines[k]))
        for i,(stamp,start,end,amount,status) in enumerate(line):
            require(amount==total and status==lines[k][i][1] and stamp not in received)
            received[stamp] = k,i,start,end
    matched = {}
    require(len(received)==len(forecasts)==expected)
    for pred in forecasts:
        stamp,owner,rank,mask,ready,read,initial,last = pred
        k,i,start,end = received.pop(stamp)
        require(start<=ready<=read<end)
        require((k!=initial)==order[i][1] and (k,i) not in matched)
        if owner is not None:
            require((owner,rank)==(k,i))
        matched[k,i] = pred,start,end
    require(not received)
    return matched


def digest(rows):
    return sha256(a.encode(rows)).hexdigest()


def commit(rows,smoke):
    seal = dict(blocks=len(rows),operations=sum(len(r['live']['prepare'][0]) for r in rows),
                observations=digest(rows),version=sys.version.split()[0])
    if not smoke:
        seal['program'] = subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
        require(not (HERE/'seal367.json').exists())
        print(json.dumps(seal),flush=True)
        for _ in range(1200):
            if (HERE/'seal367.json').exists():
                result = subprocess.run(['git','show','HEAD:./seal367.json'],cwd=HERE,capture_output=True)
                if result.returncode==0 and json.loads(result.stdout)==seal:
                    break
            time.sleep(1)
        else:
            raise TimeoutError('no matching seal')
        require(digest(rows)==seal['observations'])
    return seal


def main():
    require(sys.argv[1:] in (['--smoke'],['--collect']))
    smoke = '--smoke' in sys.argv
    model,tables = fit()
    require(tables==json.loads((HERE/'seal364b.json').read_bytes())['tables'])
    data = list(selected())
    require(len(data)==24)
    if smoke:
        data = (data[0], data[4])
    rows = [collect(model,j,r,smoke) for j,r in enumerate(data)]
    seal = commit(rows,smoke)
    from check367 import score
    result = score(rows,data,smoke)
    if not smoke:
        with (HERE/'results367.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
            f.write('\n')
    print(result['live']['prepare/paired/all'],result['binding'])


if __name__=='__main__':
    main()
