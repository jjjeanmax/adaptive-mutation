"""Joint comparison 55. Generate inputs only, without invoking any policy.

The public plan uses logical clock values. They are never observations
of latency. There are no assignments of outcomes or hidden reference phases.
"""
import hashlib
from itertools import product
import json
from pathlib import Path
import sys
from uuid import UUID

PLAN = "paired55-v1"
SEED = "20261223-55"
KINDS = ('items','access','find','channel','retain')
CASES = ('steady','flip','both','gap','missing','shadow','wrong','conflict')
END = ('close','cancel','confirm')
HERE = Path(__file__).resolve().parent


def sha(b):
    return hashlib.sha256(b).hexdigest()


def number(*parts):
    return int(sha(json.dumps([SEED,*parts],separators=(',',':')).encode()),16)


def name(*parts):
    return UUID(int=number(*parts) % 2**128, version=4).hex


def service(op, kind):
    """Match the in-memory service schema with symbolic timestamps."""
    base = dict(id=op, src={'items':'edge','access':'edge','channel':'other'}.get(kind,'local'),
                dst='store', channel=name(op,'path') if kind=='channel' else None)
    field = 'content' if kind in ('find','retain') else kind
    result = dict(base, items=None, access=None)
    secondary = None
    if field=='content':
        result['items']=['sample']
        key = sha(b'entry')
        body = sha((op+'/sample').encode())
        returned = dict(id=op,part=1,returned_ns=36,key_digest=key,body_digest=sha(body.encode()))
        used = dict(id=op,part=1,used_ns=37,query_digest=None,matches=None,
                    stored_digest=None,object_id=None)
        if kind=='find':
            used.update(query_digest=key,matches=[body])
        else:
            used.update(stored_digest=returned['body_digest'],object_id='copy')
        secondary=[returned,used]
    elif kind=='items':
        result['items']=['entry']
    elif kind=='access':
        result['access']=True
    return dict(opened=34,start=35,cut=38,request=dict(base,fields=[field]),
                reply=result,secondary=secondary)


def point(block, side):
    kind, order, keep, case, end = block
    who = {key:name(block,side,key) for key in ('session','task','operation')}
    op = who['operation']
    a,b = name(op,'first'),name(op,'second')
    original, alternate = (b,a) if end=='confirm' else (a,b)
    target = alternate if side and case!='shadow' else original
    grant = None if case=='missing' else alternate if case=='wrong' else original
    changed = name(op,'different') if case=='conflict' else None
    events = [[1,0,'issue',a],[2,1,'propose',b],
              [3,2,'reject' if end=='close' else 'accept',b],[4,3,end,b]]
    history = dict(ref=name(op,'doc'),version=4,events=events,pair=sorted((a,b)),
                   box=target,binding=who)
    # Strictly negative final debits, only the first position is below its threshold.
    moves = [[box,12,i,x] for box in sorted((a,b))
             for i,x in enumerate((28,3,-21 if box==a else -17))]
    packet = dict(movements=moves,history=history)
    obs = [['use',order[0],200],['advertise',order[1],200]]
    refresh = [] if case=='gap' else [['s' if keep=='e' else 'e',200]]
    order_row = dict(policy='phase',seed=number(block,'choice') % 2**30,
                     distorted=changed,grant=grant)
    first = dict(version=1,latency=5,history=obs,target=target,refresh=refresh,
                 service=service(op,kind))
    reserve = dict(box=target,count=0,ledger=packet)
    calls = []
    for peer, kind_, sent, answer in [('source','next',10,order_row),
                                       ('service','prepare',30,first),
                                       ('recorder','reserve',50,reserve)]:
        ticket = name(op,kind_)
        reply = dict(identity=who,ticket=ticket,kind=kind_,stamp=sent+9,answer=answer)
        calls.append(dict(peer=peer,ticket=ticket,sent=sent,arrived=sent+10,reply=reply))
    return dict(series='approval49',op=op,who=who,calls=calls,tick=70)


def generate():
    blocks = list(product(KINDS,('es','se'),('e','s'),CASES,END))
    points = [point(b,side) for b in blocks for side in (0,1)]
    points.sort(key=lambda p:number(p['op'],'order'))
    return points


def manifest(points):
    body = b''.join(json.dumps(p,separators=(',',':'),sort_keys=True).encode()+b'\n'
                    for p in points)
    return dict(plan=PLAN,seed=SEED,n=len(points),unique=len({p['op'] for p in points}),
                input_sha256=sha(body),generator_sha256=sha(Path(__file__).read_bytes().replace(
                    b'\r\n',b'\n')),protocol_sha256=sha((HERE/'PLAN.md').read_bytes().replace(
                    b'\r\n',b'\n')))


if __name__ == '__main__':
    rows = generate()
    result = manifest(rows)
    if len(rows)!=960 or len({p['op'] for p in rows})!=960:
        raise ValueError('incomplete plan')
    path = HERE/'manifest.json'
    if sys.argv[1:]==['--freeze']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    elif sys.argv[1:] or json.loads(path.read_bytes())!=result:
        raise ValueError('plan mismatch')
    print(result)
