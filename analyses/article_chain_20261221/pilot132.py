"""One local, passive, two-task snapshot per process. No network or controller."""
from pathlib import Path
import re
import sys

STEP = 50_000_000
REQUEST = 4*STEP
DUE = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('invalid prefix')


def alias(x):
    return type(x) is str and re.fullmatch('[a-z0-9]{12,64}',x) is not None


def validate(block):
    check(type(block) is dict and set(block)=={'session','until_ns','tasks'})
    until = block['until_ns']
    check(alias(block['session']) and type(until) is int and REQUEST<=until<=3_000_000_000)
    tasks = block['tasks']
    check(type(tasks) is list and len(tasks)==2)
    for task in tasks:
        check(type(task) is dict and set(task)=={'task','complete','events'})
        check(alias(task['task']) and type(task['complete']) is bool and type(task['events']) is list)
        last = 0
        for e in task['events']:
            check(type(e) is dict and set(e)=={'occurred_ns','received_ns','bytes'}
                  and all(type(i) is int for i in e.values()))
            check(0<=e['occurred_ns']<=e['received_ns']<until and last<=e['received_ns']
                  and e['bytes']>0)
            last = e['received_ns']
    check(tasks[0]['task']!=tasks[1]['task'])


def estimate(engine,block):
    validate(block)
    until = block['until_ns']
    last = until//STEP
    request = (until//REQUEST)*REQUEST
    rows = []
    for item in block['tasks']:
        task = item['task']
        result = dict(task=task,request_ns=request,reason='missing_source',label=None,
                      possible=list(range(6)))
        if item['complete']:
            i = 0
            events = item['events']
            for tick in range(4,last+1):
                group = []
                while i<len(events) and events[i]['received_ns']<tick*STEP:
                    e = events[i]
                    group.append(dict(occurred_s=e['occurred_ns']/1e9,received_s=e['received_ns']/1e9,
                                      source='flow',bytes=e['bytes']))
                    i += 1
                reply = engine.update(dict(session=block['session'],task=task,tick=tick,final=tick==last,
                                           sources=dict(http=True,auth=True,flow=True),events=group))
                if reply['request_ns']==request:
                    labels = reply['possible']
                    result.update(reason=reply['reason'],possible=labels)
                    if reply['reason'] in ('immediate','refreshed') and len(labels)==1:
                        result['label'] = 'quiet' if labels[0]==0 else 'active'
            check(result['reason']!='missing_source')
        rows.append(result)
    return dict(session=block['session'],until_ns=until,tasks=rows)


def at_use(snapshot,reply,elapsed_ns):
    """Elapsed at coordinator from sending observe to use, conservatively including transport."""
    validate(snapshot)
    check(reply['session']==snapshot['session'] and reply['until_ns']==snapshot['until_ns'])
    check(type(elapsed_ns) is int and elapsed_ns>=0)
    by_task = {r['task']:r for r in reply['tasks']}
    check(len(by_task)==len(reply['tasks'])==2 and set(by_task)=={i['task'] for i in snapshot['tasks']})
    request = snapshot['until_ns']//REQUEST*REQUEST
    out = {}
    for item in snapshot['tasks']:
        key = item['task']
        row = by_task[key]
        check(row['request_ns']==request)
        age = snapshot['until_ns']-request+elapsed_ns
        possible = row['possible']
        label = None
        if age>=DUE:
            reason = 'expired'
        elif not item['complete']:
            reason = 'missing_source'
        else:
            reason = row['reason']
            check(type(possible) is list and all(type(k) is int and 0<=k<=5 for k in possible))
            if reason in ('immediate','refreshed'):
                check(len(possible)==1)
                label = 'quiet' if possible[0]==0 else 'active'
            check(label==row['label'])
        out[key] = dict(label=label,reason=reason,age_bound_ns=age)
    return out


if __name__=='__main__':
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import live96
    with live96.frozen.threadpool_limits(limits=1):
        engine = live96.Stream()
        print('{"ready":true}',flush=True)
        try:
            line = sys.stdin.buffer.readline()
            check(line.endswith(b'\n'))
            response = estimate(engine,live96.parse(line))
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            response = dict(reason='invalid_record',tasks=[])
        sys.stdout.buffer.write(live96.pack(response))
        sys.stdout.buffer.flush()
