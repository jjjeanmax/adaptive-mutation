"""Paired timing after bit-for-bit equivalence. Does not change the first capture."""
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

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from waiter367 import (Waiter, PAGES, selected, inputs, schedule, link, digest,
                       require)
from equality367 import models
from check367 import timelines, references, percentiles

ARMS=('control','original','fast','ahead')


async def run(model, lines, order, arm):
    w=None if arm=='control' else Waiter(model,prepare=arm=='ahead')
    slots=[asyncio.Queue() for _ in lines]
    receipts=[[] for _ in lines]
    forecasts,arrivals=[],[]
    loop=asyncio.get_running_loop()

    async def client(queue,requests,received):
        for op,_ in requests:
            start=now()
            reply=w.accept(*op) if w else loop.create_future()
            queue.put_nowait((op,reply))
            stamp,page,status=await reply
            end=now()
            received.append((stamp,start,end,sum(page),status))

    tasks=[asyncio.create_task(client(*parts)) for parts in zip(slots,lines,receipts,strict=True)]
    if w:
        for task in tasks:
            w.register(task)
    tasks_index={task:k for k,task in enumerate(tasks)}
    source=None
    for i,(indices,swap) in enumerate(order):
        batch={k:await slots[k].get() for k in indices}
        for k in indices:
            destination=1-k if swap else k
            op,_=batch[k]
            reply=batch[destination][1]
            arrival=now()
            decision=w.inspect(reply,*op) if w else None
            if w:
                require(decision is not None)
                predicted=tasks_index[decision.task]
                rank,mask=decision.number,decision.mask
            else:
                predicted=rank=mask=None
            ready=now()
            page_source=PAGES[op[1]]
            before_read=now()
            page=bytes(page_source)
            stamp=token_bytes(12).hex()
            status=lines[destination][i][1]
            value=(stamp,page,status)
            if w:
                w.deliver(reply,decision,value,status=status)
            else:
                reply.set_result(value)
            forecasts.append((stamp,predicted,rank,mask,ready,before_read,k,source))
            arrivals.append(arrival)
            source=destination
    await asyncio.gather(*tasks)
    if w:
        for task in tasks:
            w.close(task)
    return forecasts,receipts,arrivals


def collect(j,rec,arms,refs):
    flip=int(bool(rec['scenario']) and j%2)
    lines=inputs(rec,flip)
    order=schedule(lines,j)
    outcomes={}
    answers=None
    for arm in arms:
        observations=asyncio.run(run(refs[arm],lines,order,arm))
        events=link(*observations[:2],lines,order)
        outcomes[arm]=observations
        if arm!='control':
            guesses={p:v[0][3] for p,v in events.items()}
            if answers is not None:
                require(guesses==answers)
            answers=guesses
    return dict(order=arms,live=outcomes,flip=flip)


def commit(rows,timing):
    require(not (HERE/'seal367b.json').exists())
    program=subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
    seal=dict(program=program,observations=digest(rows),blocks=len(rows),**timing)
    print(json.dumps(seal),flush=True)
    for _ in range(1200):
        if (HERE/'seal367b.json').exists():
            doc=subprocess.run(['git','show','HEAD:./seal367b.json'],cwd=HERE,capture_output=True)
            if doc.returncode==0 and json.loads(doc.stdout)==seal:
                break
        time.sleep(1)
    else:
        raise TimeoutError('no matching seal')
    require(digest(rows)==seal['observations'])
    return seal


def score(rows, data):
    times=timelines(data)
    blocks=defaultdict(Counter)
    paired=defaultdict(Counter)
    live=defaultdict(Counter)
    clocks=defaultdict(list)
    for j,(row,rec) in enumerate(zip(rows,data,strict=True)):
        lines=inputs(rec,row['flip'])
        group='paired' if len(lines)>1 else 'single'
        order=schedule(lines,j)
        truth,pairs=references(rec,row['flip'],lines,times[rec['id']],False)
        outputs={name:link(*row['live'][name][:2],lines,order) for name in ARMS}
        control=outputs['control']
        for arm in ARMS:
            first=row['order'].index(arm)==0
            blocks[arm].update(n=1,first=int(first))
            events,_,arrivals=row['live'][arm]
            by_nonce={e[0]:t for e,t in zip(events,arrivals,strict=True)}
            flags={}
            local=defaultdict(Counter)
            for pair,(q,tags) in truth.items():
                p,start,end=outputs[arm][pair]
                base,cut,returned=control[pair]
                nonce,owner,rank,mask,ready,read,initial,last=p
                start_service=by_nonce[nonce]
                require(start<=start_service<=ready<=read<end)
                for tag,n in [('ready',ready-start),('read',read-start),('end',end-start),
                              ('arrival',start_service-start),('lookup',ready-start_service)]:
                    clocks[arm+'/'+tag].append(n)
                if arm=='control':
                    continue
                require(p[6:]==base[6:])
                cost=ready-start
                exact=int(mask==1<<q and (owner,rank)==pair)
                room=min(base[5]-cut,250_000_000)
                possible=int(cost<room and ready<read)
                metrics=dict(n=1,exact=exact,excluded=int(not mask & (1<<q)),
                             arrived=int(start_service-start<room),
                             possible=possible,before_read=possible*exact,
                             before_end=int(cost<min(250_000_000,returned-cut) and ready<end)*exact,
                             equal=int(read==ready),own=int(ready<read and cost<250_000_000)*exact)
                flags[pair]=metrics
                local[q].update(metrics)
                for tag in tags+['slot'+str(row['order'].index(arm))]:
                    live[f'{arm}/{group}/{tag}'].update(metrics)
            if arm=='control':
                continue
            for metric in ('exact','before_read','before_end','possible','arrived'):
                blocks[arm+'/'+group][metric]+=int(all(5*d[metric]>=4*d['n'] for d in local.values()))
            blocks[arm+'/'+group]['n']+=1
            for l,r in pairs:
                paired[arm].update(n=1,**{m:int(flags[l][m] and flags[r][m])
                     for m in ('arrived','possible','exact','before_read','before_end')})
    previous=json.loads((HERE/'results367.json').read_bytes())
    for arm in ARMS[1:]:
        require(blocks[arm]['first']==6)
        for group in ('paired','single'):
            for tag in ['all']+[f'q{i}' for i in range(6)]:
                ref='intake/'+group+'/'+tag
                if ref in previous['live']:
                    for key in ('n','exact','excluded'):
                        require(live[arm+'/'+group+'/'+tag][key]==previous['live'][ref][key])
    return dict(blocks=dict(blocks),live=dict(live),paired=dict(paired),
                durations_ns={k:percentiles(v) for k,v in clocks.items()})


if __name__=='__main__':
    source,compiled,timing=models()
    refs=dict(control=None,original=source,fast=compiled,ahead=compiled)
    plans=list(permutations(ARMS))
    Random(367_991).shuffle(plans)
    data=list(selected())
    require(len(data)==len(plans)==24)
    rows=[collect(j,rec,plans[j],refs) for j,rec in enumerate(data)]
    seal=commit(rows,timing)
    result=score(rows,data)
    with (HERE/'results367b.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=1)
        f.write('\n')
    print([result['live'][arm+'/paired/all'] for arm in ARMS[1:]])
