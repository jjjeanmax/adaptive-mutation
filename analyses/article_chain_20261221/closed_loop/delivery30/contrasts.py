"""Retrospective controls. No timing credit or new blind samples."""
from collections import Counter, defaultdict
from audit import BASE, INDEX, PHASES, collect, check


def direct(v):
    # This intentionally uses only current observables, including the
    # positive lab marker. No task labels, scenario names, or hidden plan.
    if not v['marker']:
        return 'q0'
    if v['field']=='content':
        return 'q5' if v['stored'] else 'q3'
    return {'items':'q1','access':'q2','channel':'q4'}[v['field']]


def compare(rows):
    # Conditional on the laboratory proxy. Even a perfect classification
    # of this marker would be a measurement of a simulation channel.
    for name in ('correct','common','all'):
        group = [v for v in rows if name=='all' or v['fault']==name]
        print(name,len(group),'marker binary',sum(
            v['marker']==(v['role']!='q0') for v in group),
            'direct singletons',sum(direct(v)==v['role'] for v in group))
    by = defaultdict(Counter)
    binary = Counter()
    for v in rows:
        if v['fault'] not in ('correct','common'):
            continue
        key = (v['actor_seen'],v['field'],v['stored'],v['marker'],v['current'],v['same'])
        by[key][v['role']]+=1
        binary[(v['fault'],v['marker'],v['same'])]+=1
    print('shared signatures',len(by),Counter(tuple(sorted(c.values())) for c in by.values()))
    print('inputs',sorted(binary.items()))
    return by


def transitions(rows):
    matrix = Counter()
    correct = Counter()
    for v in rows:
        old = v['previous']
        if not old:
            continue
        k = old['role'],v['role']
        matrix[k]+=1
        correct[k]+=int(old['answers']['bound']==[k[0]] and v['answers']['bound']==[k[1]])
    check(set(matrix.values())=={60} and len(matrix)==36,'transition balance')
    print('two correct endpoints per 60, q0..q5')
    for k in PHASES:
        print(k,[correct[k,t] for t in PHASES])


if __name__=='__main__':
    for node in INDEX:
        print(node)
        rows = collect(BASE/node)
        compare(rows)
        transitions(rows)
