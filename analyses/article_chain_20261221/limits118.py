"""Paired counterexamples on the exhaustive design, including the other worker."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import verify_calls118 as audit

HERE=Path(__file__).resolve().parent


def bounds(groups):
    counts=Counter()
    obvious=Counter()
    edges=Counter()
    for c in groups.values():
        counts.update(c)
        if len(c)==1:
            obvious.update(c)
        else:
            audit.require(len(c)==2 and len(set(c.values()))==1,'unbalanced pair')
            edges[tuple(sorted(c))] += min(c.values())
    # Class-specific upper bounds. Spending the full error budget of a neighbour
    # twice on different edges is not allowed when forming the overall bound.
    cap={q:n//20 for q,n in counts.items()}
    gain=Counter()
    sacrifice=Counter()
    for (a,b),n in edges.items():
        gain[a]+=min(cap[b],n)
        gain[b]+=min(cap[a],n)
        sacrifice[a]+=n
        sacrifice[b]+=n
    minimum=sum((4*n+4)//5 for n in counts.values())
    upper=sum(obvious.values()) + min(sum(edges.values()),sum(min(sacrifice[q],cap[q]) for q in counts))
    return dict(observations=sum(counts.values()),groups=len(groups),collisions=sum(edges.values()),
                pair_count={f'q{a}/q{b}':v for (a,b),v in edges.items()},
                fixed=sum(obvious.values()), forced_best=sum(obvious.values())+sum(edges.values()),
                total_cap_5pct=upper, required=minimum,
                by_role={f'q{q}':dict(n=n,fixed=obvious[q],budget=cap[q],required=(4*n+4)//5,
                             cap_5pct=obvious[q]+gain[q]) for q,n in counts.items()})


def calculate(path):
    report=audit.audit(path)
    groups=defaultdict(Counter)
    widths={w:defaultdict(Counter) for w in audit.WIDTHS}
    history=defaultdict(Counter)
    for line in path.read_bytes().splitlines():
        row=json.loads(line)
        roles=tuple(op['role'] for worker in row['workers'] for op in worker)
        outputs=tuple(tuple(op['products']) for worker in row['workers'] for op in worker)
        width=row['width']
        for pos,q in enumerate(roles):
            # Stronger than deployable information: even give the verifier the
            # three other roles, the future outputs, the slot and the delivery plan.
            twin=(width,row['mode'],pos,outputs,roles[:pos]+roles[pos+1:])
            groups[twin][q]+=1
            widths[width][twin][q]+=1
            # Also check a rule that sees only the permitted task-local prefix.
            history[width,pos%2,outputs[pos-pos%2:pos+1]][q]+=1
    full=bounds(groups)
    simple=bounds(history)
    audit.require(full['observations']==report['counts']['calls'] and
                all(full[k]==simple[k] for k in full if k!='groups'),'design drift')
    return dict(sha256=report['sha256'],twins=full,local_prefix=simple,
                by_width={str(w):bounds(v) for w,v in widths.items()})


if __name__=='__main__':
    data=calculate(HERE/'calls118.jsonl')
    target=HERE/'limits118_result.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        audit.require(len(sys.argv)==1 and data==json.loads(target.read_bytes()),'changed')
    print(data['twins'])
