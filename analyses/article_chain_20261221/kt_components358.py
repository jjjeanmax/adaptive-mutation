"""Descriptive decomposition, using checked aggregates only. No causal inference."""
import json
from itertools import permutations
from pathlib import Path
from fractions import Fraction


ROOT = Path(__file__).absolute().parent
KINDS = ('address','path','key')


def decompose(sets):
    def at(members):
        key = '+'.join(k for k in KINDS if k in members) or 'none'
        x = sets[key]
        if x[3]!=32144 or not 0<=x[0]<=x[1]<=1152 or not 0<=x[2]<=x[3]:
            raise ValueError('incompatible populations')
        return x[0],x[2]

    def gain(left,right):
        return left[0]-right[0],right[1]-left[1]

    full = gain(at(()),at(KINDS))
    increments = {k:[] for k in KINDS}
    for path in permutations(KINDS):
        for i,k in enumerate(path):
            increments[k].append(gain(at(path[:i]),at(path[:i+1])))
    mean = {k:tuple(Fraction(sum(v),6) for v in zip(*steps))
            for k,steps in increments.items()}
    if tuple(map(sum,zip(*mean.values())))!=full:
        raise ValueError('effect does not sum')
    return full,mean


def main():
    data = json.loads((ROOT/'kt_scope.json').read_bytes())
    totals = json.loads((ROOT/'kt_bundles356.json').read_bytes())['totals']
    whole = data['all']
    other = data['no_address']
    members = [v for k,v in data.items() if k not in ('all','no_address')]
    if len(members)!=7 or sum(v['n'] for v in members)!=1152:
        raise ValueError('classes')
    for rule in ('none',*KINDS,'by_phase','by_outlet'):
        if (totals[rule]!=whole[rule] or list(map(sum,zip(*(v[rule] for v in members))))!=whole[rule]
                or list(map(sum,zip(*(data[k][rule] for k in ('path','key','key+path')))))!=other[rule]):
            raise ValueError(rule)
    if any(sum(v['phase_actions'].values())!=v['n'] for v in data.values()):
        raise ValueError('actions')
    gap = lambda v:v['address'][0]-v['by_phase'][0]
    a = whole['phase_actions']
    print('non-address actions',a['path']+a['key'],whole['n'])
    print('net difference: no address, remainder, total',
          gap(other),gap(whole)-gap(other),gap(whole))
    full,mean = decompose(totals)
    print('net changes',full)
    for k,(benefit,cost) in mean.items():
        print(k,str(benefit),str(cost),f'{float(100*benefit/full[0]):.2f}',f'{float(100*cost/full[1]):.2f}')


if __name__=='__main__':
    main()
