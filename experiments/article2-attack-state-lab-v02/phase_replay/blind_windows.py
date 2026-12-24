"""Passive two-model comparison. This stage accepts no ground truth or action data."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_replay.order_check import load, SEL
from phase_replay.background_check import frozen, PIN
from phase_order import SequenceStream
from phase_background import BackgroundStream
from phase_observations import observe

CUT = 200_000_000
MODELS = {'ordered': SEL, 'background': PIN}
FIELDS = {'http':{'method','status','bytes'},'auth':{'success'},'flow':{'bytes'}}


def require(ok):
    if not ok:
        raise ValueError('invalid blind window or plan')


def unique(pairs):
    require(len({k for k,_ in pairs})==len(pairs))
    return dict(pairs)


def parse(blob):
    return json.loads(blob.decode('utf-8'),object_pairs_hook=unique)


def pack(value):
    return (json.dumps(value,ensure_ascii=True,allow_nan=False,sort_keys=True,
                       separators=(',',':'))+'\n').encode('ascii')


def digest(data):
    return sha256(data).hexdigest()


def key(row):
    ids = row['session'],row['task']
    require(all(type(s) is str and re.fullmatch('[a-z0-9]{12,64}',s) for s in ids))
    return ids


def roster(plan):
    require(type(plan) is dict and set(plan)=={'version','models','tasks','observation_sha256'} and
            plan['models']==MODELS and plan['version']=='blind-windows/1' and
            type(plan['tasks']) is list and plan['tasks'] and
            re.fullmatch('[a-f0-9]{64}',plan['observation_sha256']))
    tasks = {}
    for item in plan['tasks']:
        require(type(item) is dict and set(item)=={'session','task','windows'} and
                type(item['windows']) is int and 0<item['windows']<=10_000_000)
        scope = key(item)
        require(scope not in tasks)
        tasks[scope] = item['windows']
    return tasks


def symbols(events, index, sources):
    require(type(events) is list and type(sources) is dict and set(sources)==set(FIELDS)
            and all(type(f) is bool for f in sources.values()))
    first = (index-1)*CUT
    last = first
    for event in events:
        require(type(event) is dict and event.get('source') in FIELDS)
        source = event['source']
        require(sources[source] and set(event)==FIELDS[source]|{'source','received_ns','occurred_ns'})
        t, started = event['received_ns'],event['occurred_ns']
        require(type(started) is int and type(t) is int and 0<=started<=t and last<=t<index*CUT)
        if source=='http':
            require(event['method'] in ('GET','POST','other'))
        _, code = observe(dict(event,received_s=t/1e9,occurred_s=started/1e9))
        # Integer nanoseconds define the half-open interval. Use the same
        # float representation as the previous cut for an exact left boundary.
        yield ((index-1)*.2 if t==first else t/1e9), code
        last = t


def predictors():
    ordered,settings = load()[0]['ordered']
    alt,other = frozen(PIN)['background']
    return dict(ordered=(ordered,SequenceStream(**settings)),background=(alt,BackgroundStream(**other)))


def infer(plan, observations):
    counts = roster(plan)
    require(digest(observations)==plan['observation_sha256'])
    seen = dict.fromkeys(counts,0)
    heads = predictors()
    for line in observations.splitlines():
        row = parse(line)
        require(type(row) is dict and set(row)=={'session','task','window','events','sources'})
        scope = key(row)
        k = row['window']
        require(scope in counts and type(k) is int and k==seen[scope]+1 and k<=counts[scope])
        events = list(symbols(row['events'],k,row['sources']))
        seen[scope] = k
        result = {}
        for name,(model,state) in heads.items():
            ans = model.score(*state.cut(scope,k*.2,events,row['sources']))
            result[name] = dict(possible=list(ans.possible),reason=ans.reason,
                                probabilities=list(ans.probabilities))
            if k==counts[scope]:
                state.close(scope)
        yield dict(session=scope[0],task=scope[1],window=k,answers=result)
    require(seen==counts)


def predict(plan_bytes, pin, observations):
    require(digest(plan_bytes)==pin)
    plan = parse(plan_bytes)
    rows = list(infer(plan,observations))
    return pack(dict(version='blind-decisions/1',plan_sha256=pin,models=MODELS,rows=rows))


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('plan',type=Path)
    cli.add_argument('plan_sha256')
    cli.add_argument('observations',type=Path)
    cli.add_argument('dest',type=Path)
    args = cli.parse_args()
    output = predict(args.plan.read_bytes(),args.plan_sha256,args.observations.read_bytes())
    with args.dest.open('xb') as f:
        f.write(output)
    print(digest(output))
