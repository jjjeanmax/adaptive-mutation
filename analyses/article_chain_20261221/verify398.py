"""Audit only published aggregates; no access to the private row-level clock."""
from collections import Counter
import json
from pathlib import Path
import math

HERE = Path(__file__).resolve().parent


def read(key):
    return json.loads((HERE/(key+'.json')).read_text('utf8'))


def require(condition, label):
    if not condition:
        raise ValueError(label)


def partition(groups, subgroup, label):
    total = Counter()
    for block in subgroup:
        total.update(block)
    require(dict(total)==groups,label)


def verify_local(name):
    data = read('results'+name)
    seal = read('seal'+name)
    require(data['seal']==seal,'seal')
    g = data['groups']
    for k, item in g.items():
        n = item['n']
        if k=='flat':
            require(n==item['accepts']==2*item['mistakes'],'flat')
            continue
        require(sum(item['relation_'+c] for c in ('hit','wrong','unknown'))==n,'scope')
        for rule in ('exclusive','guard','forced'):
            require(sum(item[rule+'_'+c] for c in ('hit','wrong','open'))==n,'decision')
            require(0<=item[rule+'_timely']<=item[rule+'_hit'],'deadline')
        require(item['guard_hit']==item['guard_wrong']==0,'unassisted phase')
        if 'arrived' in item:
            require(item['exclusive_timely']<=item['exact_upper']<=item['arrived']
                    <=item['source']<=n,'receipt bounds')
            require(item['timely']<=min(item['own'],item['arrived']),'timing')
        if 'full' in item:
            require(item['correct_full']==item['full']<=item['timely']<=item['eligible']
                    <=n==item['own']==item['exclusive_hit'],'local bounds')
    routes=['same','other_account','replacement','return']
    phases=['q'+str(i) for i in range(6)]
    for arm in (['prepared/','on_claim/'] if name=='398' else ['']):
        all_rows=g[arm+'all']
        for keys in [routes,phases]:
            partition(all_rows,[g[arm+k] for k in keys],arm+'components')
        require(all_rows['relation_hit']==all_rows['n']==2*all_rows['forced_wrong'],'scope misuse')
        if arm:
            for keys in [['0','1','8'],['shared','distinct']]:
                partition(all_rows,[g[arm+k] for k in keys],arm+'load')
            for d in ['0','1','8']:
                for keys in [phases,['shared','distinct']]:
                    partition(g[arm+d],[g[arm+d+'/'+k] for k in keys],arm+d)
            require(data['twins']==720 and data['distinct_views']==2160
                    and seal['triples']==2880==all_rows['n'],'groups')
            require(g[arm+'shared']['exclusive_hit']==0 and
                    g[arm+'distinct']['exclusive_hit']==1440,'assignment')
        else:
            require(2*all_rows['n']==2*seal['pairs']==data['identities']==2880,'identities')
            for field, part in [('exclusive_wrong','lost_alternative'),('relation_wrong','lost_account')]:
                require(g['check/old_'+part][field]==g['check/'+part][
                        field.replace('_wrong','_open' if 'exclusive' in field else '_unknown')]
                        and g['check/'+part][field]==0,'partial')
    print(name,len(g),'aggregate groups checked')


def verify_cases():
    data = read('results398c')
    seal = read('seal398c')
    previous = read('results393d')
    for key in ['held','held_single','held_no_shared','clean_fit_clean_test']:
        item=data[key]
        n=item['n']
        if key!='clean_fit_clean_test':
            for field in ['forced_right','confusion','confident','brier3']:
                require(item['scores']['full'][field]==previous[key]['scores']['full'][field],
                        'historical baseline')
            for suffix in ['', 'org_']:
                counts = [data['ambiguity'][key][suffix+label]['disjoint_pairs']
                          for label in ('full','rows','values')]
                require(counts==sorted(counts,reverse=True),'ambiguity monotonicity')
        for k,r in item['scores'].items():
            cm=r['confusion']
            require(r['forced_right']==sum(cm[j][j] for j in range(3)),'forced')
            for mat in [cm,r['confident']]:
                require([sum(line) for line in mat]==item['grades'],'row totals')
            bins=r['tp_calibration']
            ece=sum(abs(count*p-y) for count,p,y in bins if count)/n
            require(math.isclose(ece,r['ece_tp'],abs_tol=1e-10) and
                    sum(c for c,_,_ in bins)==n and
                    sum(y for _,_,y in bins)==item['grades'][0],'calibration')
        for k,d in item['diffs'].items():
            a,b=[item['scores'][j] for j in k.split('-')]
            require(math.isclose(d['mean'],a['org_brier3']-b['org_brier3'],abs_tol=1e-10)
                    and sum(d['won_tied_lost'])==item['organizations'],'organization delta')
            require(d['meets']==(d['ci'][1]<0 and a['ece_tp']<=b['ece_tp']
                                  and a['brier3']<=b['brier3']),'criteria')
    require(data['held']['n']==seal['inputs']['held']['incidents']==46650,'GUIDE cases')
    print('398c checked on four samples')


if __name__ == '__main__':
    for name in ['398','398b']:
        verify_local(name)
    verify_cases()
