"""Verify the sealed 425 aggregate without access to the primary session."""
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
    seal=json.loads((HERE/'seal425.json').read_bytes())
    doc=json.loads((HERE/'results425.json').read_bytes())
    check(doc['seal']==seal and seal['blocks']==len(doc['blocks'])==16)
    check(seal['tables']==json.loads((HERE/'seal424c.json').read_bytes())['tables'])
    check(seal['calibration']==json.loads((HERE/'seal369.json').read_bytes())['tables'])
    totals = doc['totals']
    check(totals['audit']['masks']==8*totals['audit']['tickets'])
    rows=defaultdict(Counter)
    cells=list(product((0,1),(0,1),(3,5),(0,1)))
    rng=random.Random(425)
    rng.shuffle(cells)
    fields=doc['fields']
    paired=defaultdict(lambda:defaultdict(Counter))
    for block,cell in zip(doc['blocks'],cells,strict=True):
        check(cell==tuple(block[k] for k in ('pace','dwell','level','change')))
        check(block['order']==''.join(rng.sample('AT',2)))
        groups=defaultdict(Counter)
        for tag,v in block['counts'].items():
            values=dict(zip(fields,v,strict=True))
            check(all(type(x) is int and 0<=x<=values['n'] for x in v))
            check(values['strict']<=values['own']<=values['exact'])
            check(values['strict']<=values['common'])
            check(sum(values[k] for k in ('excluded','exact','missing','unknown'))<=values['n'])
            rows[tag].update(values)
            groups[tag.rsplit('/',1)[0]].update(values)
            channel,arm,phase=tag.split('/')
            base='current_loss' if arm.endswith('_loss') else 'current'
            ref=dict(zip(fields,block['counts'][f'{channel}/{base}/{phase}'],strict=True))
            check(all(values[x]==ref[x] for x in ('n','common','no_request','early')))
            check(values['strict']==ref['strict']+values['gained']-values['lost'])
            if arm not in ('gap','unaware','gap_loss','unaware_loss'):
                check(values['excluded']==ref['excluded']+values['new_excl']-values['repaired'])
        for key,x in groups.items():
            paired['cell'+str(cell[0])+str(cell[1])][key].update(x)
            paired['all'][key].update(x)
            paired['blocks'][key].update({'up' if x['gained']>x['lost'] else
                            'down' if x['gained']<x['lost'] else 'level':1})
    check(set(rows)=={t for t in totals if t.split('/')[0] in ('joint','request','reader')})
    for tag,v in rows.items():
        check(dict(v)==totals[tag])
    for arm in ('current','reset','stream','gap','unaware'):
        for tail in ('','_loss'):
            key=arm+tail
            for metric in ('episode','routine'):
                rec=totals[metric+'/'+key]
                check(rec['n']==totals[metric+'/current']['n'])
                check(rec['exact']==totals[metric+'/current'+tail]['exact']+rec['gained']-rec['lost'])
            # After a missed event, waiting gives up singleton hits and avoids exclusions.
            for q in range(1,6):
                cell=lambda section,model: totals.get(f'{section}/{model}{tail}/q{q}',Counter())
                a,b,z=cell('call','gap'),cell('call','unaware'),cell('gap_zone','gap')
                check(b['exact']-a['exact']==z['lost'])
                check(b['excluded']-a['excluded']==z['avoided'])
    return totals, paired


if __name__=='__main__':
    totals,summary=load()
    print(totals['audit'])
    for k,v in summary['all'].items():
        print(k, *(v[m] for m in ('n','strict','own','exact','excluded','missing','gained','lost','new_excl','repaired')))
