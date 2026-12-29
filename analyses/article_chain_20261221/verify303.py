"""Offline consistency checks of the frozen, aggregate-only experimental record."""
from collections import Counter
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).parent.resolve()
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def get(name):
    data = json.loads((HERE/(name+'.json')).read_bytes())
    for k,h in data.get('pins',{}).items():
        p = next(p for p in (HERE/k,LAB/k,LAB/'workflow_phase_link_public/mole'/k) if p.exists())
        check(sha(p)==h)
    if 'program' in data:
        check(sha(HERE/(name.replace('scores','score')+'.py'))==data['program'])
    return data


def verify():
    f = get('forecasts303')
    z = get('scores303')
    h = get('strict303')
    check(sha(HERE/'forecasts303.json')==z['seal']==h['seal']==
          '4b7cc6e071228991d1c60e0a119f3bbf66de4e5475e66185a43c7d9fd97e39eb')
    check(sha(HERE/'bound299c.py')==z['bound'])
    lookup = []
    for i,tab in enumerate(f['training']):
        ratios = sorted({F(2*b+1,2*a+1) for _,a,b in tab})
        lut = {tuple(key):1+ratios.index(F(2*b+1,2*a+1)) for key,a,b in tab}
        hits = lambda cut:sum(a for key,a,b in tab if lut[tuple(key)]>=cut)
        check(hits(f['cut'][i])*20<=11314<hits(f['cut'][i]-1)*20)
        lookup.append(lut)
    lookup.append(lookup[1])
    for n,r in z['data'].items():
        check(f['inputs'][n]['counts']['first']==r['info']['observed'])
        for group in ('every','linked','paired','same_body','both_intact','other_author'):
            for j,arm in enumerate(('count','prior','loss')):
                rows = r[group][arm]
                t,bins = rows['totals'],rows['bins']
                if not bins:
                    check(t=={'power':None})
                    continue
                rank = lambda key:lookup[j].get(tuple(key),0)
                for k,all_key,marked in [(1,'n0','fp'),(2,'n1','tp')]:
                    check(sum(v[k] for v in bins)==t[all_key])
                    check(sum(v[k] for v in bins if rank(v[0])>=f['cut'][j])==t[marked])
                check(sum(a+b for key,a,b in bins if not rank(key))==t['unknown'])
                slopes = {F(0),*(F(b,a) for _,a,b in bins if a)}
                bound = min(s*t['n0']/20+sum(max(0,b-s*a) for _,a,b in bins) for s in slopes)
                check(bound/t['n1']==F(t['power']))
                if group in ('paired','same_body','both_intact'):
                    alt = h['data'][n][group]
                    check(alt['pairs']==t['n0']==t['n1'])
                    check(all(t[key]==v for key,v in alt[arm].items()))
                    check(t['tp']-t['fp']==t['correct']-t['reversed'])
    n = get('nested303')['data']
    c = get('control303')['data']
    totals = Counter()
    for name in c:
        check(n[name]['file_pairs']==c[name]['own']['use']['n0'])
        totals.update(n[name])
    check(totals['overlap']==totals['same_stamps']==1184 and totals['file_pairs']==1203)
    v = get('delivered303b')['results']
    timings = get('timing303')['stats']
    day = get('outcome303')
    check(day['prior']==sha(HERE/'delivered303b.py') and day['seal']==h['seal'])
    for k,t in v.items():
        if not k.endswith('both'):
            check(timings[k+'_strict_order']['seen']==t['distinct_line_later_only'])
    for group,key in [('paired','paired'),('same_body','matched_text'),('strict','tight')]:
        check(all(sum(x[0] for x in t.values())==h['data']['qwen36_27b_single_day'][group]['pairs']
                  for t in day['results'][key].values()))
    print('303 offline aggregates, ranks, predictions, dual bounds, matches and timing OK')


if __name__=='__main__':
    verify()
