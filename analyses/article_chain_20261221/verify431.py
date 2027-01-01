"""Verify the sealed 431 aggregates offline without importing any lab service."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
import random

HERE = Path(__file__).resolve().parent
MODES = ('full','loss','overlap')
ARMS = ('clean','hole','type','prior','carry','service')


def check(ok,what):
    if not ok:
        raise ValueError(what)


def total(rows):
    out = Counter()
    for r in rows:
        out.update(r)
    return out


def phases(c,prefix):
    return total(c.get(f'{prefix}/q{i}',{}) for i in range(6))


def verify(block):
    c = block['counts']
    audit = c['audit']
    check(audit['positions']==18*audit['tickets'] and audit['control']>0,'monitor size')
    for key,count in c.items():
        check(all(type(n) is int and n>=0 for n in count.values()),key)
        if 'exact' in count:
            # The two sides of a pair may have a missing and a wrong answer at once.
            other = max(count['missing'],count['excluded']) if key.startswith('pair/') else (
                count['missing']+count['excluded'])
            check(count['own']<=count['exact']<=count['n']-other,key)
        if 'strict' in count:
            check(count['strict']<=min(count['own'],count['possible_strict'],count['common']),key)
    for i in range(6):
        label = f'/q{i}'
        live = Counter(c['live'+label])
        check(live['strict']<=live['possible_strict']<=live['instant']<=live['common'],'control')
        check(live['strict']==live['preclient']+live['sooner']-live['delayed'],'two receivers')
        check(live['missing']==live['no_call'],'no hidden operation in service')
        for tag in ('context','context_loss'):
            check(live['n']==Counter(c.get(tag+label,{}))['n'],'context count')
        for mode in MODES:
            primary = Counter(c.get(mode+'/service'+label,{}))
            for metric in ('n','exact','excluded','missing','common'):
                check(live[metric]==primary[metric],'service mismatch')
            check(live['strict']>=primary['strict'],'order of issue')
            base = Counter(c.get(mode+'/hole'+label,{}))
            for arm in ARMS:
                v = Counter(c.get(mode+'/'+arm+label,{}))
                check(v['n']==live['n'] and v['strict']==base['strict']+v['gained']-v['lost'],'strict delta')
                check(v['excluded']==base['excluded']+v['new_excl']-v['repaired'],'exclusion delta')
            for prefix in ('','pair/','call/'):
                def item(key):
                    return Counter(c.get(prefix+key+label,{}))
                full = item('full/service')
                check(full==item('full/clean')==item('full/carry'),'complete history')
                for k in ('n','missing','excluded','own','exact','strict'):
                    check(full[k]==item(mode+'/service')[k],'service depends on loss schedule')
    for mode in MODES:
        for arm in ARMS:
            tag = mode+'/'+arm
            check(phases(c,'call/'+tag)==Counter(c.get('episode/'+tag,{})),'phase sum')
            pairs = phases(c,'pair/'+tag)
            ref = phases(c,'pair/'+mode+'/hole')
            check(pairs['n']==ref['n'] and pairs['exact']==ref['exact']+pairs['gained']-pairs['lost'],'pair total')
            for cohort in ('routine','episode'):
                r = Counter(c.get(cohort+'/'+tag,{}))
                b = Counter(c.get(cohort+'/'+mode+'/hole',{}))
                missing = Counter(c.get('hidden/'+cohort+'/'+tag,{}))
                check(r['n']==b['n'] and r['exact']==b['exact']+r['gained']-r['lost'],'request total')
                check(r['excluded']==b['excluded']+r['new_excl']-r['repaired'],'excluded')
                check(r['missing']==(missing['n'] if arm in ('hole','type','prior') else 0),'missing')
    check(audit['tickets']==c['retire/audit']['calls'],'retirement count')
    z = Counter(c.get('retire/stops',{}))
    check(z['n']==Counter(c['live/q0'])['n'],'stop count')
    check(z['removed_exact_own']<=z['removed_own']<=z['own']<=z['acquired']<=z['n'],'retirement')
    for kind in ('active','flight','processing'):
        x = Counter(c.get('retire/'+kind,{}))
        check(x['both_exact_own']<=x['both_exact']<=x['peer_exact']<=x['held']==x['preserved']<=x['n'],'peer')
        check(x['same_request_exact']<=x['same_request']<=x['held'],'overlap')


def read():
    result = json.loads((HERE/'results431.json').read_bytes())
    seal = json.loads((HERE/'seal431.json').read_bytes())
    check(result['seal']==seal and seal['blocks']==16 and len(seal['observations'])==64,'seal')
    cells = list(product((0,1),(0,1),(3,5),(0,1)))
    random.Random(431).shuffle(cells)
    merged = {}
    for i,(params,b) in enumerate(zip(cells,result['blocks'],strict=True)):
        check(params==tuple(b[k] for k in ('pace','dwell','level','change')),'design')
        check(b['reset']==1 and b['order']==('AT' if i%2 else 'TA'),'order')
        verify(b)
        for key,row in b['counts'].items():
            merged.setdefault(key,Counter()).update(row)
    return merged,result['blocks']


def paired(blocks,mode,reference,route='pair'):
    """Cell differences only. Jobs in a cell share the same service."""
    def value(c,arm):
        tag = mode+'/'+arm
        if route=='pair':
            return phases(c,'pair/'+tag)['own']
        if route=='transition':
            return phases(c,tag)['strict']
        raise ValueError(route)
    gaps = [value(b['counts'],'service')-value(b['counts'],reference) for b in blocks]
    return (sum(gaps),sum(g>0 for g in gaps),sum(g==0 for g in gaps),sum(g<0 for g in gaps),
            min(sum(gaps)-g for g in gaps))


if __name__=='__main__':
    c,blocks = read()
    print(len(blocks),'blocks',dict(c['audit']))
    for k in ('live','context','context_loss'):
        print(k,[(c[k+'/q'+str(q)]['strict'],c[k+'/q'+str(q)]['n']) for q in range(6)])
    for mode in MODES:
        for arm in ARMS:
            k = mode+'/'+arm
            r = c['routine/'+k]
            t = phases(c,k)
            p = phases(c,'pair/'+k)
            print(k,'pair',p['own'],p['n'],'routine exclusions',r['excluded'],r['n'],
                  'strict',t['strict'],t['n'])
    for mode in MODES:
        for ref in ('hole','type','prior','carry'):
            print(mode,ref,paired(blocks,mode,ref),paired(blocks,mode,ref,'transition'))
    print(dict(c['retire/stops']))
