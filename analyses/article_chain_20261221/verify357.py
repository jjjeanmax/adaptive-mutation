"""Audit published aggregates, no access to individual measurements or data drives."""
from pathlib import Path
import json
from math import ceil, log

ROOT = Path(__file__).absolute().parent


def read(name,seal):
    a = json.loads((ROOT/name).read_text('utf8'))
    h = (ROOT/seal).read_text('utf8')
    assert all(a[k] in h and len(a[k])==n for k,n in [('seed',40),('sha256',64)])
    return a


def add(rows):
    entries = list(rows)
    assert entries
    return {f:sum(v.get(f,0) for v in entries) for f in set().union(*entries)}


def verify(v):
    assert 0<=v['timely']<=v['correct']<=v['n']
    assert v['correct']+v['unresolved']<=v['n']
    # Uncertainty may itself exclude a true label.
    assert v['n']-v['correct']-v['unresolved']<=v['exclusion']<=v['n']-v['correct']
    if 'with_prep' in v:
        assert 0<=v['with_prep']<=v['timely']


def ab(file,seal,conditions,methods):
    data = read(file,seal)
    for m in data['total']:
        assert m in methods
        agg = data['total'][m]
        assert agg['n']==conditions*240 and agg['pairs']==conditions*120
        assert agg==add(v[m] for v in data['phase'].values())
        for field in ('load','load_order','position'):
            if field not in data:
                continue
            totals = add(v[m] for k,v in data[field].items() if field!='position' or '/' not in k)
            assert all(totals[f]==agg[f] for f in totals)
        passes = []
        for cond in sorted(set(k.split('/')[0] for k in data['phase'])):
            z = [data['phase'][f'{cond}/q{j}'][m] for j in range(6)]
            assert [v['n'] for v in z]==[120,24,24,24,24,24]
            for v in z:
                verify(v)
            t = add(z)
            assert t['pairs']==120 and 2*t['both']<=t['timely']<=120+t['both']
            assert 2*t['both_correct']<=t['correct']<=120+t['both_correct']
            if all(5*x['timely']>=4*x['n'] and 20*x['exclusion']<=x['n'] for x in z):
                passes.append(cond)
            print(file,m,cond,*(t[k] for k in ('correct','timely','exclusion','both')))
        print('80/5',m,passes)
    return data


def main():
    a=ab('trial357.json','SEAL357.md',9,('base','process','pickup','peer','joint'))
    b=ab('local357.json','SEAL357B.md',8,('local','supported','one_group'))
    for field in ('phase','load_order'):
        assert all(v['supported']==v['one_group'] for v in b[field].values())
    assert a['total']['joint']['before_use']==b['total']['local']['before_use']==0
    assert a['n']['work_verified']==2160
    c=read('matched357.json','SEAL357C.md')
    assert c['total']=={'disagree':0,'measured':576}
    for path in ('local','ipc'):
        for stage in ('read','field','confirmed'):
            key=stage+'/'+path
            phase=add(v for k,v in c['phase'].items() if '/'+key+'/' in k)
            assert phase==add(v for k,v in c['load'].items() if '/'+key+'/' in k)
            assert phase==add(v for k,v in c['position'].items() if k.startswith(key+'/'))
            assert phase['n']==576
            for cond in ('distinct','same','changed'):
                prefix=cond+'/'+key
                rows=[c['phase'][prefix+'/'+q] for q in ('q0','q3','q5')]
                assert [v['n'] for v in rows]==[96,48,48]
                for v in rows:
                    verify(v)
                t=add(rows)
                p=c['pairs'][prefix]
                assert p['pairs']==96 and 2*p['both']<=t['timely']<=96+p['both']
                assert 2*p['both_before']<=t['before_sql']<=96+p['both_before']
            print(key,phase)
    pub=json.loads((ROOT/'circuit357.json').read_text('utf8'))
    z=add(pub['by_pr'].values())
    assert pub['job_names_identical'] and (z['same_steps'],z['approved'],z['exact'],z['member'])==(44,24,0,0)
    print('zero errors, IID only',[(n,round(100*(1-.05**(1/n)),2)) for n in (24,48,120)])
    print('minimum IID n per comparison',ceil(log(.05)/log(.95)))


if __name__=='__main__':
    main()
