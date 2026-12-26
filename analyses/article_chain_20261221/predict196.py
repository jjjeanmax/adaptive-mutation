"""Freeze local-prefix predictions before reading any reference summary."""
from itertools import permutations
import json
import sys
from collect196 import LAB,HERE,COMMON,check,digest,write
from dispatch196 import source,PIN

sys.path.insert(0,str(LAB))
from phase_task_purpose import Dispatch,PurposeCatalog,Read,Task

PLANS = '1b56728e70f700fde867601194b6a3327fe184fe5f7f0864eba7f9bfd37b5af0'
FAMILIES = {'jsreftest':'reftest','web-platform-test262':'web-platform'}


def families(choices):
    return sorted({FAMILIES.get(k,k) for k in choices})


def shortcut(names, universe):
    match = [k for k in ('web-platform','reftest') if 'target.'+k+'.tests.tar.zst' in names]
    return match if len(match)==1 else families(universe)


def binding(g,v,r):
    return Task('archive',g,v['build'],r['task'],'worker',str(r['run']))


def details(answer):
    return dict(possible=sorted(answer.compatible),family=families(answer.compatible),
                reason=answer.reason,dispatch=answer.used_dispatch)


def forecasts(group,record,plans):
    build = record['build']
    model = PurposeCatalog('archive',build,{k:frozenset(v) for k,v in record['catalog'].items()})

    def facts(row):
        # The clock is a timestamp of local recording, not external ingestion.
        task = binding(group,record,row)
        proof = plans[row['task']]
        plan = (Dispatch(task,frozenset(proof['packages']),proof['at'],0) if proof else None)
        history = tuple(Read(task,e['name'],e['done'],i+1) for i,e in enumerate(row['prior']))
        now = Read(task,COMMON,row['common']['at'],len(history)+1)
        return now,history,plan

    results = {}
    for row in record['rows']:
        now,h,plan = facts(row)
        check(all(x.received<=now.received for x in h))
        at = model.estimate
        result = {
            'object':at(now),
            'received':at(now,h,serialized=True),
            'catalog_only_before':at(h[-1],h[:-1],serialized=True) if h else at(now),
            'list':at(now,h,plan,serialized=True),
            'strict':at(now,h,plan),
            'omit_one':at(now,h[:-1],serialized=True),
        }
        check(len(h)<=1,'extend leave-one-out before using a larger history')
        data = {k:details(value) for k,value in result.items()}
        prior_names = {x.obj for x in h}
        data['simple_received'] = dict(family=shortcut(prior_names,model.all))
        data['simple_list'] = dict(family=shortcut(
                prior_names | (plan.objects if plan else set()),model.all))
        results[row['task']] = data

    faults = []
    for row,other in permutations(record['rows'],2):
        now,h,plan = facts(row)
        _,neighbor,wrong = facts(other)
        # Controlled substitutions of content at the local slots, never an
        # assertion that a neighbor's real events were available at those times.
        sibling = tuple(x._replace(position=i+1,received=now.received) for i,x in enumerate(neighbor))
        target = now._replace(position=len(sibling)+1)
        swap = tuple(x._replace(task=now.task) for x in sibling)
        check(plan is not None and wrong is not None)
        foreign = wrong._replace(received=plan.received)
        same = foreign._replace(task=now.task)
        fault = {
            'prior_visible':model.estimate(target,sibling,serialized=True),
            'prior_hidden':model.estimate(target,swap,serialized=True),
            'list_visible':model.estimate(now,h,foreign,serialized=True),
            'list_hidden':model.estimate(now,h,same,serialized=True),
            'both_hidden':model.estimate(target,swap,same,serialized=True),
        }
        faults.append(dict(task=row['task'],other=other['task'],
                           variants={k:details(v) for k,v in fault.items()}))
    return dict(estimates=results,faults=faults)


def predict():
    raw = (HERE/'dispatch196.json').read_bytes()
    check(digest(raw)==PLANS)
    plans = json.loads(raw)
    inputs = source()
    check(len(plans)==15 and set(plans)=={x['task'] for v in inputs.values() for x in v['rows']})
    pins = {f.name:digest(f.read_bytes()) for f in (
        HERE/'collect196.py',HERE/'dispatch196.py',HERE/'predict196.py',
        LAB/'phase_task_purpose.py',LAB/'phase_task_completion.py')}
    return dict(inputs=PIN,lists=PLANS,pins=pins,
                groups={g:forecasts(g,v,plans) for g,v in inputs.items()})


if __name__=='__main__':
    write('sealed196',predict(),sys.argv[1:]==['--write'])
