"""Post hoc paired analysis: a registered assignment and its common-error control.

Cross the hidden owner only within the exercise. Neither receiver-side table
changes nor actual delivery clocks are synthesized. The two origin states
are not asserted to be equally likely.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import score128b as s
from score128 import require, DUE_NS


def analyze(rows):
    observed = defaultdict(Counter)
    scenarios = defaultdict(Counter)
    by_shape = defaultdict(Counter)
    origins = defaultdict(Counter)
    by_receipt = defaultdict(Counter)
    pair = defaultdict(lambda:[[],[]])
    for row,fact in rows:
        k = fact['handler']
        q = fact['q']
        n = fact['n']
        source = tuple(row['columns']),row['kind'],row['changed']
        read = source, row['receiver']
        projected = (n,fact['cache'],k,row['receiver'],source)
        arrived = row['t'][4]
        early = arrived < min(fact['start']+DUE_NS,fact['end'])
        view = row['views'][7]
        pair[projected][int(q!=0)].append((view,q,early))
        clean,wrong = row['reservations']
        observed[(read,clean)][q] += 1
        by_receipt[read][q] += 1
        for tag,owner in [('clean',clean),('fault',wrong)]:
            scenarios[(read,owner)][q] += 1
            shape = source,owner == row['receiver']
            by_shape[shape][q] += 1
            origins[(read,owner)][tag] += 1
    # In accounting for the common error the two documents are functions of
    # the proposed recipient. An actual receiver and proposed recipient fix them.
    collision = Counter()
    for key,c in observed.items():
        both = scenarios[key]
        for q,n in c.items():
            opposite = sum(v for r,v in both.items() if bool(q)!=bool(r))
            if opposite:
                collision['clean_with_opposite'] += n
                if origins[key]['fault']:
                    collision['in_both_sources'] += n
    pairs = defaultdict(Counter)
    for (n,cache,k,receiver,_), (first,second) in pair.items():
        for (one,a,t),(two,b,u) in zip(first,second):
            require(a==0 and b==k,'reference')
            for g in ('all',f'{n}_{cache}',f'q{k}'):
                pairs[g].update(total=1,distinct=one!=two,
                                correct=one==[a] and two==[b],
                                on_time=one==[a] and two==[b] and t and u)

    def partition(items):
        return dict(total=sum(c.total() for c in items.values()),groups=len(items),
                    maximum=sum(max(c.values()) for c in items.values()),
                    mixed=sum(c.total() for c in items.values() if len(c)>1),
                    cross=sum(c.total() for c in items.values() if 0 in c and len(c)>1))
    require(sum(c.total() for c in scenarios.values())==2*len(rows),'paired observation count')
    return dict(pairs=pairs,collisions=collision,honest=partition(observed),
                no_owner=partition(by_receipt),both_worlds=partition(scenarios),
                both_worlds_without_ids=partition(by_shape))


if __name__=='__main__':
    source,data = s.load()
    result = analyze(data)
    result['input'] = source['sha256_lf']
    dest = Path(__file__).with_name('ambiguity128_result.json')
    if sys.argv[1:]==['--write']:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(not sys.argv[1:] and result==json.loads(dest.read_bytes()),'reproduction')
    print(result['collisions'],result['pairs']['all'],result['both_worlds'])
