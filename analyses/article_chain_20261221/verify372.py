"""Reproduce the two aggregate checks. Pass --archive for the pinned R05/R06 rerun."""
from pathlib import Path
import json
import sys
from math import isclose

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from external372 import audit


def require(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def load(suffix):
    report = json.loads((HERE/f'results372{suffix}.json').read_bytes())
    require(report['seal']==json.loads((HERE/f'seal372{suffix}.json').read_bytes()))
    return report


def additive(whole,parts):
    for k,n in whole.items():
        require(isclose(n,sum(piece.get(k,0) for piece in parts),abs_tol=1e-8))


def verify():
    doc = load('')
    require(doc['seal']['program']=='2ad3e9ddec72166ea55eb41313a3efc2dcaf6541')
    y,n = map(sum,zip(*doc['seal']['training']))
    require((y,n)==(85,2776) and doc['prior']==(y+1)/(n+2))
    require(doc['totals']==dict(records=216,returns=170713,unknown=1614))
    groups = doc['summary']
    require(len(groups)==16)
    for k,block in groups.items():
        t = block['totals']
        bins = list(block['bins'].values())
        require(sum(x['n'] for x in bins)==t['visible'])
        require(sum(x['y'] for x in bins)==t['positive'])
        require(isclose(t['ece'],sum(abs(x['p']-x['y']) for x in bins)/t['visible']))
        require(isclose(t['base'],t['positive']*(1-doc['prior'])**2+
                        (t['visible']-t['positive'])*doc['prior']**2))
        require(t['better']+t['worse']+t['tie']+t['empty']==t['records'])
        require(t['corresponding_end']==t['stops'] and not t['return_in_time'])
        require(t['positive']==block['outcomes']['2']['n'])
        require(sum(z['excluded_direct'] for z in block['outcomes'].values())==
                t['visible']-t['positive'])
        require(sum(z['chosen'] for z in block['outcomes'].values())==0)
        for label,v in block['methods'].items():
            require(v['strict']<=v['hit']<=v['in_time']<=v['observed']<=v['n']==t['q2'])
            if label!='direct':
                require(v['hit']==0)
        if k.endswith('/all'):
            parts = [groups[k[:-3]+g] for g in ('higher_legit','slower_agent','nominal')]
            additive({field:v for field,v in t.items()
                      if field not in ('ece','prior_ece','rate','predicted','brier_mean','base_mean')},
                     [p['totals'] for p in parts])
            for arm,v in block['methods'].items():
                additive(v,[p['methods'][arm] for p in parts])
    print('372: 216 R06 recordings. Transition counts, rates and calibration checked.')
    doc = load('b')
    require(doc['seal']['program']=='ca11da8a2a936bd7ee767ac211f6d2d43a20187a')
    groups = doc['groups']
    require(doc['pairs']==144 and doc['seal']['blocks']==288)
    for k,r in groups.items():
        for label,v in r.items():
            require(v['strict']<=v['own']<=v['source']<=v['exact']<=v['n'])
            require(v['lost']+v['exact']+v['multiple']+v['excluded']==v['n'])
    for arm,v in groups['all'].items():
        for keys in (['early','late'],['q0','q1','q2'],['order0','order1']):
            additive(v,[groups[k][arm] for k in keys])
        for method in ('early','late'):
            additive(groups[method][arm],[groups[method+'/'+str(ms)][arm] for ms in (0,80,320)])
            for ms in (0,80,320):
                name = method+'/'+str(ms)
                additive(groups[name][arm],[groups[f'{name}/q{q}'][arm] for q in range(3)])
    require(groups['all']['operation']['exact']==288)
    require(groups['q0']['literal']['excluded']==144 and groups['all']['guarded']['multiple']==288)
    require(groups['late/320']['operation']['source']==0)
    print('372B: 288 paired executions. Operation, conditional roles and timing checked.')
    print(audit())


if __name__=='__main__':
    verify()
    if sys.argv[1:]==['--archive']:
        from capture372 import capture, fit, digest, raw
        from score372 import score
        doc = load('')
        training = fit()
        require(training==doc['seal']['training'])
        rows = capture(training)
        require(digest(rows)==doc['seal']['observations'])
        require(doc==dict(seal=doc['seal'],**score(rows,training,raw('r06'))))
        print('Recomputed all archive outputs and matched the original prediction digest.')
