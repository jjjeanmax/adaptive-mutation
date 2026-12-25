"""Post hoc compatibility under a single source fault. No latency credit.

The exercise witness counters are derived from pre-action registrations and
local data access only. The times of the already measured decisions serve
only as historical cuts. Task binding is assumed externally confirmed.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
import sys
from score130b import PINS, HERE, check, Invocation
from phase_source_robust import SourceBounds, Observation, Restriction, ALL
from phase_approval_scope import Document, Basis, Binding

FORM = {1:(1,),2:(2,3),3:(4,),4:(5,)}
BITS = {0:(4,),1:(1,3),2:(2,5)}
GROUPS = {'order':'assignment', 'copy':'assignment', 'kind':'sensor','fields':'sensor'}
METHODS = {'assume_clean': SourceBounds(GROUPS,0),
           'separate_copies': SourceBounds(dict(GROUPS,copy='execution'),1),
           'two_roots': SourceBounds(GROUPS,1)}


def prefix(m, methods=METHODS):
    key = Invocation(*m['key'])
    registered,ready,start,seen,_,_,at = m['t']
    check(registered < start and ready < start and m['exec_at'] < start, 'late binding')
    # No extra version witness was collected: binding is a fixed assumption.
    b = Basis(Document(key.session,key.task,'table'),m['version'],key.call,registered)
    scope = Binding(key,b,start)
    def row(origin,values):
        return Restriction(scope,origin,seen,seen,seen+250_000_000,values)
    effect = row('kind',(0,)+FORM[m['kind']])
    def branch(a,b,mask):
        owner = lambda v: (0,) if v==m['receiver'] else ALL[1:]
        readings = row('order',owner(a)),row('copy',owner(b)),effect,row('fields',(0,)+BITS[mask])
        return {name:method.current(Observation(scope,at),at,readings,complete=True).possible
                for name,method in methods.items()}
    plan, real, fields = m['registered'],m['exec_owner'],m['used']
    yield 'clean',branch(plan,real,fields)
    yield 'field_swap',branch(plan,real,(0,2,1,3)[fields])
    for v in range(3):
        if v != plan:
            yield 'both_orders',branch(v,v,fields)
            yield 'one_copy',branch(plan,v,fields)


def measure(folder):
    files = [folder/(name+'.jsonl.gz') for name in ('seen','truth')]
    check(tuple(sha256(f.read_bytes()).hexdigest() for f in files)==PINS,'archives')
    summary = defaultdict(Counter)
    with gzip.open(files[0]) as x,gzip.open(files[1]) as y:
        for xx,yy in zip(x,y,strict=True):
            guesses = [list(prefix(m)) for m in json.loads(xx)]
            for cases,ref in zip(guesses,json.loads(yy),strict=True):
                q = 0 if ref['owner']==ref['receiver'] else ref['handler']
                for scenario,views in cases:
                    for mode,codes in views.items():
                        row = summary[scenario+'/'+mode]
                        row['n'] += 1
                        row['excluded'] += q not in codes
                        row['singleton'] += len(codes)==1
                        row['right_singleton'] += codes==(q,)
                        row['size_'+str(len(codes))] += 1
    for name,row in summary.items():
        check(row['n']==(25600 if name.startswith(('both_orders','one_copy')) else 12800),'total')
        if name.endswith('/two_roots'):
            check(row['excluded']==0,'one-root coverage')
    return dict(descriptive_only=True,assumes_binding=True,timing_verified=False,
                rows={k:dict(v) for k,v in sorted(summary.items())})


if __name__=='__main__':
    data = measure(HERE/'receiver130b')
    path = HERE/'sources130_result.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8') as out:
            json.dump(data,out,indent=2,sort_keys=True)
            out.write('\n')
    else:
        check(not sys.argv[1:] and data==json.loads(path.read_bytes()),'changed report')
    for k,v in data['rows'].items():
        print(k, v)
