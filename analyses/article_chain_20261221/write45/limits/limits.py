"""Oracle ceiling on observed categorical relations, on active calls only."""
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def signature(row):
    """No condition, identity value, timing, reference or future slot state."""
    obs = row['obs']
    work, key = obs['work'], obs['key']
    field = work['field']
    j = {'items':1,'access':2,'channel':4}.get(field)
    if field=='content':
        j = {'match':3,'copy':5}[work['product'][0]]
    labels = [r['target'] for r in obs['order']+obs['use']]
    relation = ''.join(str(labels.index(x)) for x in labels)
    grant = row['grant']
    if grant is None:
        witness = 'missing'
    elif grant['key']!=key:
        witness = 'other'
    else:
        witness = 'same' if grant['object']==row['output']['object'] else 'different'
    return j,relation,witness


def groups(folder):
    index = json.loads((folder/'index.json').read_bytes())
    for name in ('owner.jsonl','issued.jsonl','applied.jsonl','left.bin','right.bin'):
        if sha256((folder/name).read_bytes()).hexdigest()!=index[name]:
            raise ValueError('input digest mismatch')
    def records(name):
        return list(map(json.loads,(folder/(name+'.jsonl')).read_bytes().splitlines()))
    files = [(folder/(n+'.bin')).read_bytes() for n in ('left','right')]
    result = defaultdict(Counter)
    rows = zip(records('issued'),records('owner'),records('applied'),strict=True)
    for i,(row,owner,applied) in enumerate(rows):
        sig = signature(row)
        values = [b[512*i:512*i+512] for b in files]
        occupied, = [k for k,block in enumerate(values) if block!=bytes(512)]
        block = values[occupied]
        order_id = json.loads(block[:384].rstrip(b'\0'))['key']
        if not (order_id==owner['key']==row['obs']['key']):
            raise ValueError('unbound order')
        swapped = block[400:480]!=bytes(80)
        if swapped!=(order_id!=applied['current']):
            raise ValueError('change not corroborated')
        if swapped:
            continue
        result[sig][int(occupied!=owner['target'])] += 1
    return result


def ceiling(table):
    # A cell can report q0, qj or both. Any other answer is weakly dominated.
    ks = sorted({key[0] for key in table})
    n0 = sum(v[0] for v in table.values())
    cap0 = n0//20
    # (total q0 exclusions, lowest qj recall) -> largest total of correct q0.
    outer = {(0,Fraction(1)):0}
    mandatory = 0
    n = n0
    for j in ks:
        cells = [v for k,v in table.items() if k[0]==j]
        nj = sum(v[1] for v in cells)
        n += nj
        mandatory += sum(max(v[0],v[1]) for v in cells)
        states = {(0,0,0):0}
        for v in cells:
            a,b = v[0],v[1]
            new = {}
            for (e0,ej,cj),c0 in states.items():
                for x,y,z,t in ((0,0,0,0),(0,b,0,a),(a,0,b,0)):
                    key = (e0+x,ej+y,cj+z)
                    if key[0]<=cap0 and key[1]<=nj//20:
                        new[key] = max(new.get(key,-1),c0+t)
            states = new
        new = {}
        for (used,low),good in outer.items():
            for (e0,ej,cj),c0 in states.items():
                key = (used+e0,min(low,Fraction(cj,nj)))
                if key[0]<=cap0:
                    new[key] = max(new.get(key,-1),good+c0)
        outer = new
    safe = max(min(lo,Fraction(c,n0)) for (_,lo),c in outer.items())
    return dict(calls=n, best_correct_forced=mandatory, best_min_5pct=str(safe),
                cells=[[*k,v[0],v[1]] for k,v in sorted(table.items())])


def evaluate():
    return {node:ceiling(groups(HERE.parent/node)) for node in ('internal','mtd')}


if __name__=='__main__':
    data = evaluate()
    target = HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with target.open('xb') as f:
            f.write(json.dumps(data,indent=2).encode()+b'\n')
    if data!=json.loads(target.read_bytes()):
        raise ValueError('changed result')
    for node,row in data.items():
        print(node,row['calls'],row['best_correct_forced'],row['best_min_5pct'],row['cells'][:10])
