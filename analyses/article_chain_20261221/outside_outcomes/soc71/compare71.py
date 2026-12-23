"""Compare the saved summary with the second calculation (check71.py --all)."""
import json
from pathlib import Path
import sys


def require(cond, tag):
    if not cond:
        raise ValueError(f'Inconsistent totals: {tag}')


def compare(a, b):
    def alt(n):
        return n.replace('base','six').replace('older','old').replace('volume','total').replace('match','same')

    require({alt(k) for k in a['counts']} == set(b['conflicts']), 'profiles')
    for k,g in a['counts'].items():
        left = b['conflicts'][alt(k)]
        for field,v in g.items():
            require(v == (left[field] if field != 'rows' else left['tp']+left['bp']), (k,field))
    require({alt(k) for k in a['scores']} == set(b['models']), 'models')
    n = 0
    for name,scores in a['scores'].items():
        for split,x in scores.items():
            y = b['models'][alt(name)][split.replace('test','final')]
            for key,right in [('correct_half','correct'),('gain','recovered'),('loss','lost'),
                              ('brier','brier'),('bins','bins'),('ece','ece'),('n','n'),('orgs','orgs')]:
                require(x[key] == y[right], (name,split,key))
            require(x['decisions'] == dict(bp=y['bp'],tp=y['tp']), (name,split,'decisions'))
            require([x['better'],x['worse'],x['orgs']-x['better']-x['worse']] == y['org_changes'],
                    (name,split,'organizations'))
            direct = 0 if name=='rate' else y['support'].get('six' if name=='base' else 'extended',0)
            require(x['direct']==direct, (name,split,'direct'))
            n += 1
    print('verified profiles, score tables', len(a['counts']), n)


if __name__ == '__main__':
    compare(json.loads(Path(__file__).with_name('result.json').read_bytes()),
            json.loads(Path(sys.argv[1]).read_bytes()) if len(sys.argv)>1 else json.load(sys.stdin))
