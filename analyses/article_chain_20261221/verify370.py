"""Cross-check preserved block aggregates and the registered denominators."""
from collections import Counter, defaultdict
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent


def check(value):
    if not value:
        raise ValueError('inconsistent aggregate')


def main():
    doc=json.loads((HERE/'results370.json').read_bytes())
    check(doc['seal']==json.loads((HERE/'seal370.json').read_bytes()))
    for section in (doc,doc['monitor']):
        sums=defaultdict(Counter)
        keys=set()
        for row in section['blocks']:
            mode=row['mode']
            keys.add((mode,row['level']))
            for tag,val in row['counts'].items():
                sums[mode+'/'+tag].update(val)
                check(all(type(n) is int and 0<=n<=val['n'] for n in val.values()) or tag=='wait/outside/all')
                if 'own' in val:
                    check(val['strict']<=val['own']<=val['exact']<=val['n']-val['missing']-val['excluded'])
                    check(val['strict']<=val['possible_strict']<=val['possible'])
        check(keys=={(mode,q) for mode in ('fast','slow') for q in range(6)})
        check(len(section['blocks'])==doc['seal']['blocks']==12)
        for tag,v in sums.items():
            check(dict(v)==section['groups'][tag])
            if tag.endswith('/all') and '/outside/' not in tag:
                add=Counter()
                for q in range(6):
                    add.update(sums.get(tag[:-3]+'q'+str(q),{}))
                check(add==v)
    sums=Counter()
    for b in doc['blocks']:
        sums.update(b['audit'])
        sums['blocks']+=1
    check(sums==doc['totals'])
    for method in ('fresh','placed','narrow','guarded','guarded_loss'):
        g=(doc if method=='fresh' else doc['monitor'])['groups']
        allrows=Counter()
        for mode in ('fast','slow'):
            key=mode+'/'+method+'/first/'
            v=g[key+'all']
            allrows.update(v)
            print(key,v['own'],v['strict'],v['excluded'],v['n'])
        check(allrows['n']==sums['transitions'])
    for arm in ('guarded','narrow','guarded_loss'):
        g=doc['monitor']['groups']
        total=sum(g[m+'/'+arm+'/wait/all']['n'] for m in ('fast','slow'))
        check(total==doc['wait_bound']['n'])
    check(Counter(doc['archives']['all'])==Counter(doc['archives']['r04'])+Counter(doc['archives']['r05']))
    print('OK',sums['calls'],sums['transitions'])


if __name__=='__main__':
    main()
