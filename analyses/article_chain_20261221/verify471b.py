"""Recount 471B using local tables and an independent truth table for versions.

No phase model or SQL execution. The measured history-only decisions supply
their marginal counts. Aggregate timing does not reconstruct individual clocks.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify462 import source, numbers, require
from verify470 import digest

REV = 'd8545f89c676828274dc7e917be253f6ffeb36f9'
ARMS = ['open','base','pooled','operation','switch','direct','snapshot','current','gated']
MODES = ['stable','missing','changed','late']
ROLES = (0,1,5)
STATES = list(product((False,True),repeat=3))
COUNTS = 'n h e hold lost safe received secondary old copy fresh routine usable'
TIME = 'timely h250 early strict finished'


def source_of(state):
    a,b,c = state
    return 'old' if a else 'copy' if b and c else 'fresh'


def view(state,mode):
    return tuple(bit for i,bit in enumerate(state)
                 if not (i == 0 and mode == 'missing' or i == 2 and mode == 'late'))


def versions(state,mode):
    """Enumerate counterfactual completions instead of executing the rule."""
    return {source_of(x) != 'fresh' for x in STATES if view(x,mode) == view(state,mode)}


def reference():
    rows = defaultdict(Counter)
    ceilings = {}
    # There are 24 history, operation and notice choices for q1 and 8 for
    # q5. Each choice recurs in all eight inventories. Their identities
    # are not in the release. Use measured numbers of singletons per role
    # in the stable arm, then verify every other margin by crossing versions.
    # Rank is a counting index only, never a reconstructed prediction.
    history_holds = {'base':(6,6),'pooled':(18,6),'operation':(18,6),'switch':(12,6)}
    for mode in MODES:
        groups = defaultdict(Counter)
        for initial in STATES:
            a,b,c = initial
            actual = (not a if mode == 'changed' else a,b,c)
            source_name = source_of(actual)
            groups[view(actual,mode)][source_name] += 32
            # A certain substitute is required to withhold without losing
            # any paired routine output. All completions occur in the design.
            for other,width in [(1,24),(5,8)]:
                for rank in range(width):
                    decisions = {'open':set(range(6))}
                    for arm,held in history_holds.items():
                        decisions[arm] = {other} if rank < held[other==5] else {0}
                    for arm,state in [('snapshot',initial),('current',actual),('direct',actual)]:
                        choices = versions(state,mode)
                        decisions[arm] = {other if possible else 0 for possible in choices}
                    decisions['gated'] = decisions['pooled'] | decisions['current']
                    for arm,mask in decisions.items():
                        hold = mask == {other}
                        lost = hold and source_name == 'fresh'
                        for role in (0,other):
                            x = rows[f'{mode}/{arm}/{role}']
                            x.update(n=1,h=int(mask == {role}),e=int(role not in mask),
                                     hold=int(hold),lost=int(lost),safe=int(hold and not lost),
                                     received=int(not hold),secondary=int(role and not hold),
                                     old=int(source_name == 'old'),copy=int(source_name == 'copy'),
                                     fresh=int(source_name == 'fresh' and not lost),
                                     routine=int(not lost),usable=int(source_name != 'fresh'))
        ceilings[mode] = sum(sum(g.values()) for g in groups.values() if not g['fresh'])
    require(list(ceilings.values()) == [160,64,160,128],'zero-loss bounds')
    return {k:dict(x) for k,x in rows.items()}, ceilings


def validate(d,ref,ceilings):
    meta = d['seal']
    require(set(d) == {'rows','time','seal'} and meta['arms'] == ARMS and meta['modes'] == MODES
            and meta['blocks'] == 4*4*2*8*4 == 1024,'frozen design')
    require(set(d['time']) == set(d['rows']) == set(ref) and len(ref) == 108,'design cells')
    total = defaultdict(Counter)
    clocks = defaultdict(Counter)
    for key,expected in ref.items():
        mode,arm,role = key.split('/')
        row,t = d['rows'][key],d['time'][key]
        for fields,values in ((COUNTS,row),(TIME,t)):
            require(set(values) == set(fields.split()) and
                    all(type(v) is int and v >= 0 for v in values.values()),key)
        require(row == expected,(key,'receipt or classification'))
        n,h,e,hold,lost,safe,received,secondary,old,copy,fresh,routine,usable = numbers(row,COUNTS)
        require(n == hold+received == lost+routine and routine == old+copy+fresh,key)
        require(usable == old+copy == safe+received-fresh and hold == lost+safe,key)
        require(h+e <= n and secondary == (0 if role == '0' else received),key)
        timely,h250,early,strict,finished = numbers(t,TIME)
        # Completion is after issue. The strict result is the intersection
        # of timely-correct and ahead-of-both within the timely subset.
        require(finished <= timely <= n and early <= timely,key)
        require(max(0,h+timely-n) <= h250 <= min(h,timely),key)
        require(max(0,h250+early-timely) <= strict <= min(h250,early),key)
        require(finished == n,(key,'completion at 250 ms'))
        total[arm,role].update(row)
        clocks[arm,role].update(t)
    for mode,arm in product(MODES,ARMS):
        x,y,z = [d['rows'][f'{mode}/{arm}/{q}'] for q in ROLES]
        require((x['n'],y['n'],z['n']) == (256,192,64),mode)
        for k in set(x)-{'secondary','h','e'}:
            require(x[k] == y[k]+z[k],(mode,arm,k))
        require(y['secondary']+z['secondary']+x['hold'] == 256,(mode,arm,'paired'))
        require(x['h'] <= y['e']+z['e'] and y['h']+z['h'] <= x['e'],(mode,arm,'paired errors'))
        if not x['lost']:
            require(x['hold'] <= ceilings[mode],(mode,arm,'upper bound'))
        if arm in ('current','direct'):
            require(x['safe'] == x['hold'] == ceilings[mode],(mode,arm,'attained'))
    # Every singleton excludes the other member of its equal-input pair.
    # Even granting individually different choices between *pairs*, total
    # H for the two nonzero roles cannot exceed the q0 exclusion allowance.
    e0,e1,e5 = [total['open',str(q)]['n']//20 for q in ROLES]
    need = [(4*total['open',str(q)]['n']+4)//5 for q in ROLES]
    require((e0,e1,e5) == (51,38,12) and (need[0],need[1]+need[2]) == (820,820)
            and e1+e5 == 50 < need[0] and e0 < need[1]+need[2],'recognition ceiling')
    # Controls, planned primary and secondary outcomes and recorded strict counts.
    expected = [(0,0,0), (384,144,46), (768,288,48), (768,288,53), (576,216,43),
                (512,0,1), (512,96,0), (512,0,0), (384,0,0)]
    for arm,prior in zip(ARMS,expected,strict=True):
        a = total[arm,'0']
        stopped = a['n']-total[arm,'1']['secondary']-total[arm,'5']['secondary']
        strict = sum(clocks[arm,str(q)]['strict'] for q in ROLES)
        require((stopped,a['lost'],strict) == prior,arm)
    require(numbers(d['rows']['changed/snapshot/0'],'hold safe lost fresh') == (160,64,96,0),
            'stale version')
    require(d['time']['changed/direct/5']['strict'] == 1,'strict control')


def main():
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    d = source('471b',REV,'substitute',('capture471.py','capture470.py','capture467.py',
                                       '@phase_return471.py','@phase_pending467b.py',
                                       '@phase_handoff469.py','@phase_scope467.py'))
    ref,ceilings = reference()
    validate(d,ref,ceilings)
    edits = [('rows','changed/snapshot/0','lost'),('rows','missing/current/1','hold'),
             ('rows','late/direct/5','secondary'),('rows','stable/gated/1','e'),
             ('rows','stable/base/0','fresh'),('time','missing/current/5','strict'),
             ('time','stable/open/1','h250'),('time','late/operation/0','finished')]
    for section,key,field in edits:
        bad = deepcopy(d)
        bad[section][key][field] += 1
        try:
            validate(bad,ref,ceilings)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d) == '719f9a506db2954e005c9ccd0851685fe7b8d5c63ad06a5edabbe47bfbbb8ebc','aggregate')
    print('471b verified. 1024 pairs, 108 role cells, 18432 executions,',len(edits),'alterations rejected.')
    print('Zero-loss maxima reached by current and direct:',ceilings,'total',sum(ceilings.values()))
    print('Changed snapshot lost 96/256 routine results. Strict current/direct 0/1 of 2048 each.')
    print('At 5% exclusion H0 <= 50, H1+H5 <= 51. Required 820 each.')


if __name__ == '__main__':
    main()
