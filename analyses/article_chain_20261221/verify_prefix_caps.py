"""Exact finite-sample upper bounds on deterministic singleton decisions for the recipient trial."""
from collections import Counter, defaultdict
import json
import sys

from verify_hidden_risk import ROOT, HERE, INDEX, pinned, identity, require


ROLES = (0,3,5)


def bound(cells):
    """DP on consumed per-class exclusion allowances. An ambiguous set is dominated by all roles."""
    total = sum(cells.values(),Counter())
    require(total==Counter({p:108 for p in ROLES}),'wrong class balance')
    cap = tuple(total[p]//20 for p in ROLES)
    dp = {(0,0,0):0}
    pure = 0
    for counts in cells.values():
        if len(counts)==1:
            pure += counts.total()
            continue
        before = tuple(dp.items())
        for label in counts:
            cost = tuple(0 if p==label else counts[p] for p in ROLES)
            for spent,value in before:
                new = tuple(a+b for a,b in zip(spent,cost))
                if all(n<=limit for n,limit in zip(new,cap)):
                    dp[new] = max(dp.get(new,0),value+counts[label])
    return dict(cells=len(cells),pure=pure,upper_correct=sum(max(c.values()) for c in cells.values()),
                upper_correct_with_caps=pure+max(dp.values()),
                minimum_required=sum((4*total[p]+4)//5 for p in ROLES))


def block(root,pins):
    def load(name):
        return [json.loads(row) for row in pinned(root/name,pins[name]).splitlines()]
    truth = load('truth.jsonl')
    grants = {identity(g):g for g in load('grants.jsonl')}
    predictions = {identity(p):p for p in load('predictions.jsonl')}
    public = json.loads(pinned(root/'public.json',pins['public.json']))
    require(public['truth_sha256']==pins['truth.jsonl'],'invalid assignment seal')
    raw = load('open.jsonl')
    receiver = iter(raw)
    observed = defaultdict(list)
    for call in load('calls.jsonl'):
        if call['peer']!='open':
            continue
        row = next(receiver)
        g = grants[identity(row)]
        require(call['reply']==row and g['operation']==row['operation']
                and row['part']==1+len(observed[identity(row)]), 'bad recipient order')
        aliases = {g['primary']:'P',g['second']:'S'}
        values = tuple(sorted((aliases[addr],v) for addr,v in row['products']))
        observed[identity(row)].append((call['arrived_ns'],values))
    require(next(receiver,None) is None and len(observed)==len(grants)==len(predictions)==324,
            'incomplete observations')
    direct, history = defaultdict(Counter),defaultdict(Counter)
    for job in truth:
        for i,role in enumerate(job['bits']):
            v,lane = 1+i//2,i%2
            key = job['session'],job['tasks'][lane],v
            g,p = grants[key],predictions[key]
            t = p['tick_ns']
            access = []
            for version in range(1,v+1):
                for pos,task in enumerate(job['tasks']):
                    other = job['session'],task,version
                    permitted = grants[other]
                    seen = tuple(x for at,x in observed[other] if at<t)
                    # All last-version outputs, plus either one or two of the other live job.
                    expected = 3 if version<v else (2 if pos<=lane else 1)
                    require(len(seen)==expected and permitted['registered_ns']<t,'incorrect prefix')
                    access.append((permitted['width'],permitted['mirror'],seen))
            own = tuple(x for at,x in observed[key] if at<t)
            direct[v,lane,g['width'],g['mirror'],own][role] += 1
            history[v,lane,tuple(access)][role] += 1
    return dict(current=bound(direct),history=bound(history))


def report():
    index = json.loads(pinned(ROOT/'index.json',INDEX))
    require(set(index)==set('abcdefghijkl'),'missing condition')
    blocks = {name:block(ROOT/name,pins) for name,pins in index.items()}
    deferred = {k:v for k,v in blocks.items() if k in 'behk'}
    def combine(group):
        return {key:{field:sum(v[key][field] for v in group.values())
                     for field in next(iter(group.values()))[key]} for key in ('current','history')}
    return dict(index=INDEX,blocks=blocks,pooled_block_bounds=combine(blocks),
                deferred_block_bounds=combine(deferred),
                scope='Block known, no timing or identity predictors. Exact observed products only. '
                      'History includes both prior completed deliveries and available sibling fragments. '
                      'Each block has separate limits. Only this fixture, zero latency allowed.')


if __name__=='__main__':
    data = report()
    if sys.argv[1:]==['--verify']:
        require(json.loads((HERE/'prefix_caps.json').read_bytes())==data,'recipient bound mismatch')
        print('OK: 12 blocks, exact risk-constrained ceilings verified')
    else:
        print(json.dumps(data,indent=2,sort_keys=True))
