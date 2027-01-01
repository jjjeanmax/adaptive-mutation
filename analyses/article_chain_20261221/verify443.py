"""Audit published aggregates. Live scheduling cannot be regenerated bit-for-bit."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(key):
    return json.loads((HERE/(key+'.json')).read_bytes())


def require(test):
    if not test:
        raise AssertionError('inconsistent aggregate')


def main():
    a,b,c,d,e = [read('results443'+k) for k in ('','b','c','d','e')]
    for suffix, result, size in zip(('', 'b','c','d','e'),(a,b,c,d,e),(384,276,276,276,32),strict=True):
        seal = read('seal443'+suffix)
        require(seal == result['seal'] and seal['blocks'] == size)
    x = a['checks']
    require(x['blocks'] == 384 and x['trials'] == 1152)
    require(all(x[k] == 1152 for k in ('cleared_by_250ms','late_idle_rejected','late_next_rejected')))
    require(x['conflicting_pairs'] == 64 and x['maximum_exact_with_exclusion_budget']==256+2*(192//20))
    for role, methods in a['uses'].items():
        require(methods['full'] == dict(n=192,correct=128,excluded=0))
        for mode in ('prepare','parallel'):
            require(x[mode+'_on_time'] == 384 and methods[mode]['timely_correct']==128)
        for option in ('lost','missing','own','stale'):
            require(methods[option] == dict(n=192,correct=0,excluded=0))
    require(a['all_benign']['all']['prior']['excluded']==318)
    require(a['all_benign']['all']['full']['excluded']==128)
    old = read('results442b')
    for src, groups in b['groups'].items():
        require(groups['combined']==old['groups'][src]['combined'])
        for key, base in groups['combined'].items():
            for model in ('catalog','any','triple','confirmed'):
                row = groups[model][key]
                require(row['n']==base['n'])
                require(row['min_h']<=base['min_h'] and row['max_e']<=base['max_e'])
        require(b['checks'][src]['phase'] == (src != 'r04'))
    require(b['expanded']['catalog']['excluded_catalog']==0)
    require(b['expanded']['combined']['excluded_catalog']==24932)
    require(b['local']['catalog']=={'1':4,'3':8,'63':4})
    base = read('results442d')
    for src in ('total','r04','r05','r06'):
        require(d[src]['lost']==c[src])
        for k, row in base[src].items():
            for mode in ('complete','alternate','lost'):
                nxt = d[src][mode][k]
                require(nxt['n']==row['n'] and nxt['available']==row['available'])
                for field in ('bound','union','miss_bound','miss_union'):
                    require(all(a1>=a2 for a1,a2 in zip(row[field],nxt[field],strict=True)))
                failed = min(nxt['margin_bound'][0],nxt['safety_bound'][0]) < 0
                expected = k in ('first_q0','unresolved') or (mode=='lost' and k=='q1')
                require(failed == expected)
                row = nxt
    for case, methods in e['conditions'].items():
        for m, row in methods.items():
            items = [r[m] for k,r in e['by_delivery'].items() if k.startswith(case+'/')]
            require(row['n']==384 and len(items)==6)
            require(all(row[k]==sum(x[k] for x in items) for k in row))
            require(0<=row['timely_correct']<=row['correct']<=row['n']-row['excluded'])
        require(methods['live']==methods['revision']==methods['guard'])
    require(all(v['received']==(256 if k=='early' else 0) for k,v in e['modes'].items()))
    require(sum(v['on_time'] for v in e['modes'].values())==565)
    for name in ('old','guard','live','revision','codes'):
        print(name, {k:sum(v[name][k] for v in e['conditions'].values())
                     for k in ('n','excluded','correct','timely_correct')})


if __name__ == '__main__':
    main()
