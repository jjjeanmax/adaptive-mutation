"""Verify the sealed 427 aggregate without access to the primary session."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import random

HERE=Path(__file__).resolve().parent


def check(value):
    if not value:
        raise ValueError('inconsistent aggregate')


def load():
    seal=json.loads((HERE/'seal427.json').read_bytes())
    doc=json.loads((HERE/'results427.json').read_bytes())
    check(doc['seal']==seal and seal['blocks']==len(doc['blocks'])==16)
    check(seal['tables']==json.loads((HERE/'seal424c.json').read_bytes())['tables'])
    check(seal['calibration']==json.loads((HERE/'seal369.json').read_bytes())['tables'])
    check(seal['policy']==json.loads((HERE/'burst426d.json').read_bytes())['gate'])
    totals = doc['totals']
    check(totals['audit']['masks']==10*totals['audit']['tickets'])
    rows=defaultdict(Counter)
    cells=list(product((0,1),(0,1),(3,5),(0,1)))
    rng=random.Random(427)
    rng.shuffle(cells)
    fields=doc['fields']
    paired=defaultdict(lambda:defaultdict(Counter))
    for block,cell in zip(doc['blocks'],cells,strict=True):
        check(cell==tuple(block[k] for k in ('pace','dwell','level','change')))
        check(block['order']==''.join(rng.sample('AT',2)))
        groups=defaultdict(Counter)
        for tag,v in block['counts'].items():
            channel=tag.split('/')[0]
            if channel not in ('joint','request'):
                check(channel in ('pair','evidence','routine','after'))
                check(all(type(x) is int and 0<=x<=v['n'] for x in v.values()))
                rows[tag].update(v)
                continue
            values=dict(zip(fields,v,strict=True))
            check(all(type(x) is int and 0<=x<=values['n'] for x in v))
            check(values['strict']<=values['own']<=values['exact'])
            check(values['strict']<=values['possible_strict']<=values['common'])
            check(values['possible_strict']<=values['possible']<=values['n']-values['missing'])
            check(values['strict']+values['clock_loss']+values['unpaired_own']==values['own'])
            check(values['unpaired_own']<=values['n']-values['common'])
            check(sum(values[k] for k in ('excluded','exact','missing','unknown'))<=values['n'])
            if tag.startswith(('joint/','request/')):
                n,common,own,strict=(values[k] for k in ('n','common','own','strict'))
                bound=min(common,strict+n-values['exact']-values['missing']-
                          values['excluded']+values['timely_excluded'])
                lo=max(0,own-common)
                hi=min(own-strict,n-common)
                check(strict<=values['possible_strict']<=bound<=common)
                check(lo<=values['unpaired_own']<=hi)
                for k in (tag,tag.rsplit('/',1)[0]):
                    paired['bounds'][k].update(bound=bound,lo=lo,hi=hi)
            rows[tag].update(values)
            groups[tag.rsplit('/',1)[0]].update(values)
            channel,arm,phase=tag.split('/')
            name=arm.removesuffix('_loss')
            base=doc['versus'][name]+arm[len(name):]
            ref=dict(zip(fields,block['counts'][f'{channel}/{base}/{phase}'],strict=True))
            check(all(values[x]==ref[x] for x in ('n','no_request','early')))
            check(values['strict']==ref['strict']+values['gained']-values['lost'])
            if name!='hole':
                check(values['missing']==ref['missing'])
                check(values['excluded']==ref['excluded']+values['new_excl']-values['repaired'])
        for key,x in groups.items():
            paired['cell'+str(cell[0])+str(cell[1])][key].update(x)
            paired['all'][key].update(x)
            paired['blocks'][key].update({'up' if x['gained']>x['lost'] else
                            'down' if x['gained']<x['lost'] else 'level':1})
    check(set(rows)=={t for t in totals if t.split('/')[0] in
          ('joint','request','pair','evidence','routine','after')})
    for tag,v in rows.items():
        check(dict(v)==totals[tag])

    for tag,v in totals.items():
        kind,*parts=tag.split('/')
        if kind in ('audit','prefix'):
            continue
        if kind=='evidence':
            check(v['late_ready']<=v['ready']<=v['before_process']<=v['n'])
            continue
        arm,*sub=parts
        name=arm.removesuffix('_loss')
        baseline=doc['versus'][name]+arm[len(name):]
        ref=totals['/'.join((kind,baseline,*sub))]
        check(v['n']==ref['n'] and v['own']<=v['exact'])
        metric='strict' if kind in ('request','joint','reader') else 'exact'
        check(v[metric]==ref[metric]+v['gained']-v['lost'])
        if kind=='episode':
            for family in ('call','rank'):
                t=Counter()
                for key,x in totals.items():
                    if key.startswith(f'{family}/{arm}/'):
                        t.update(x)
                check(dict(t)==v)
        if kind=='after':
            e=totals['evidence/'+sub[0]]
            check(v['n']==(e['routine'] if sub[0]=='q0' else e['n']))
        if kind=='reader':
            x=totals[f'request/{arm}/{sub[0]}']
            check(v['strict']<=x['strict'] and v['own']<=x['own'])
            check(all(x[k]==v[k] for k in ('excluded','missing','exact','n')))
        if kind=='pair':
            check(v['n']<=totals[f'call/{arm}/{sub[0]}']['n'])
        if name in ('calibrated','lag'):
            check(v['lost']==0)
    for k in ('joint/current','request/current','request/calibrated'):
        counts=paired['bounds'][k]
        check(counts['lo']<=paired['all'][k]['unpaired_own']<=counts['hi'])
    return totals, paired


if __name__=='__main__':
    totals,summary=load()
    print(totals['audit'])
    for k in ('joint/current','request/current','request/calibrated'):
        print(k,summary['all'][k])
    for k,v in sorted(summary['all'].items()):
        print(k, *(v[m] for m in ('n','strict','own','exact','excluded','missing','gained','lost','new_excl','repaired')))
