"""Cross-check published aggregate tables without any private inputs."""
import json
from pathlib import Path
from math import isclose

HERE = Path(__file__).parent
N = (809,1049,628,358,191,81)
ARCHIVES = ('r04','r05','r06')


def load(stem):
    return json.loads((HERE/(stem+'.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def verify_bounds(bounds):
    prev = load('bounds407')
    for key,v in bounds['total'].items():
        check(sum(bounds[a][key] for a in ARCHIVES)==v)
    for name,m in bounds.items():
        for key,value in m.items():
            if 'base_' in key:
                check(prev[name][key]==value)
            if key.endswith('_min'):
                check(value<=m[key[:-3]+'max'])
        for p in ('','loss_'):
            check(m[p+'new_wrong_min']>=0)
            for tag in ('first','right','wrong'):
                check(m[p+'test_'+tag+'_min']-m[p+'base_'+tag+'_max']<=
                      m[p+'delta_'+tag+'_min']<=m[p+'delta_'+tag+'_max']<=
                      m[p+'test_'+tag+'_max']-m[p+'base_'+tag+'_min'])


def verify(stem):
    doc, seal = load('results'+stem), load('seal'+stem)
    check(doc['summary']==seal['summary'] and seal['blocks']==276)
    check(seal['observations']==doc['summary']['forecasts'])
    older = '413' if stem=='413b' else '407b'
    check(doc['summary']['original']==load('seal'+older)['observations'])
    groups = doc['groups']
    for mode,data in groups['total'].items():
        for tag,arms in data.items():
            for a,x in arms.items():
                for metric,num in x.items():
                    check(sum(groups[k][mode].get(tag,{}).get(a,{}).get(metric,0)
                              for k in ARCHIVES)==num)
                if tag=='unbound':
                    check(x['n']==2320)
                    continue
                check(0<=x['strict']<=x['phase']<=x['n']-x['excluded'])
                # For pairs one wrong assignment can coexist with a tie on the other call.
                lower = x['strict']+(0 if tag.startswith('diff') else x['wrong'])
                check(lower<=x['unique']<=x.get('window',x['n']))
                check(x['strict']+x['wrong']<=x.get('window',x['n']))
                check(x['strict']-arms['joint']['strict']==x['gain']-x['lost'])
                check(x['new_wrong']<=x['wrong'] and x['added']<=x['excluded'])
        for a in doc['summary']['arms']:
            for tag,n in [('all',202466),('routine',133181),('diff',40411),
                          ('after_gap',2124),('actual',3116)]:
                check(data[tag][a]['n']==n)
            for tag,prefix,start in [('all','q',0),('actual','actual_q',0),
                                     ('diff','diff_q',1)]:
                for k,v in data[tag][a].items():
                    check(v==sum(data[prefix+str(i)][a][k] for i in range(start,6)))
            check(tuple(data['actual_q'+str(i)][a]['n'] for i in range(6))==N)
            check(data['actual'][a]['window']==2299)
    verify_bounds(doc['allocation_bounds'])
    return doc


def main():
    first = verify('413')
    second = verify('413b')
    for name in (*ARCHIVES,'total'):
        for mode,groups in first['groups'][name].items():
            for tag,data in groups.items():
                for a in ('joint','no0','clock','both'):
                    check(data[a]==second['groups'][name][mode][tag][a])
    for mode,tags in first['calibration']['total'].items():
        for tag,groups in tags.items():
            for a,bins in groups.items():
                check(sum(b[0] for b in bins)==(202466 if tag=='all' else 80822))
                for i,(n,score,yes,sq) in enumerate(bins):
                    check((i/10-1e-10)*n<=score<=((i+1)/10+1e-10)*n)
                    check(0<=yes<=n and 0<=sq<=n)
                    if n:
                        check(sq+1e-7>=(score-yes)**2/n)
                    for j,v in enumerate(bins[i]):
                        check(isclose(v,sum(first['calibration'][d][mode][tag][a][i][j]
                                            for d in ARCHIVES)))
    diag = load('diagnose413')
    verify_bounds(diag['agreement_bounds'])
    for mode,data in diag['diagnosis'].items():
        for arm,groups in data.items():
            for q,v in enumerate(groups):
                r = second['groups']['total'][mode]['actual_q'+str(q)][arm]
                check(sum(v.values())==N[q] and v.get('strict',0)==r['strict'])
                check(v.get('wrong_lane',0)==r['wrong'])
                check(r['window']+v.get('outside',0)==N[q])
    ext = load('external413')
    check(ext['employees']==45 and ext['need']==4 and ext['no_need']==41)
    check(ext['frontier']['same_action_record']['opposite_pairs']==4*41)
    check(sum(ext['earlier_office'].values())==45)
    print('OK 413 and 413B with assignment bounds and external aggregates')


if __name__ == '__main__':
    main()
