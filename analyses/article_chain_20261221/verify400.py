"""Cross-check frozen totals without accessing any private rows or downloading data."""
from collections import Counter
import json
from math import isclose, fsum
from pathlib import Path

HERE=Path(__file__).resolve().parent


def read(key):
    return json.loads((HERE/(key+'.json')).read_bytes())


def check(ok, label):
    if not ok:
        raise ValueError(label)


def partition(g, name, tags):
    out=Counter()
    for tag in tags:
        out.update(g[name+'/'+tag])
    check(out==Counter(g[name+'/all']),name)


def guide():
    doc=read('results400')
    seal=read('seal400')
    check(seal['inputs']['fitted']==[599327,429359],'fit')
    check(seal['inputs']['held']['organizations']==889,'tenants')
    check(seal['keys']==read('seal398c')['keys'],'case set')
    for split in ('held','held_single','held_no_shared','clean_fit_clean_test'):
        row=doc[split]
        n=row['n']
        check(sum(row['grades'])==n,split)
        for k,r in row['scores'].items():
            for field in ('confident','confusion'):
                check(list(map(sum,r[field]))==row['grades'],(split,k,field))
            check(sum(r['confusion'][i][i] for i in range(3))==r['forced_right'],k)
            bins=r['tp_calibration']
            check(sum(i for i,_,_ in bins)==n and sum(a for _,_,a in bins)==row['grades'][0],k)
            check(isclose(fsum(abs(i*(p or 0)-a) for i,p,a in bins)/n,r['ece_tp'],abs_tol=1e-10),k)
        for comparison,r in row['diffs'].items():
            a,b=comparison.split('-')
            x,y=[row['scores'][h] for h in (a,b)]
            check(sum(r['won_tied_lost'])==row['organizations'],comparison)
            check(isclose(x['org_brier3']-y['org_brier3'],r['mean'],abs_tol=1e-12),comparison)
            check(r['meets']==(r['ci'][1]<0 and x['ece_tp']<=y['ece_tp']
                                and x['brier3']<=y['brier3']),comparison)
        check(not row['diffs']['mediated-direct']['meets'],split)
    check(doc['held']['n']==46650 and doc['held']['scores']['full']['forced_right']==24812,'base')
    for key in ('full','direct','mediated','seen','loss','delay'):
        a=doc['ambiguity']['held'][key]
        t,b=a['counts']
        check(a['bound']['max_right']==t-max(0,a['disjoint_pairs']-b//20),key)
    m=doc['matched']
    check(m['correct']+m['reverse']+m['tie']==m['all'],'pairs')
    print('GUIDE',doc['held']['n'],doc['held']['scores']['mediated']['forced_right'])


def recipient():
    r=read('results400a')
    a=r['archive']
    check(sum(a['status'].values())==76267 and a['requests']==sum(a['years'].values()),'archive')
    check(a['among_mixed']['rejected']==a['status']['rejected']==a['majority_errors']==853,'rejections')
    for name in ('all_test','distinct'):
        group=r[name]
        y=group['status']
        n=group['n']
        check(sum(y[s] for s in ('completed','rejected'))==n,'outcomes')
        for s in group['scores'].values():
            check(list(map(sum,s['confusion']))==[y['completed'],y['rejected']],name)
        check(isclose(group['scores']['completed_only']['brier'],y['rejected']/n),name)
        check(group['by_group']['node']['limits'][1]>0 and
              group['by_group']['request']['limits'][1]<0 and not group['passes'],name)
    check(sum(r['all_test']['status'].values())==r['info']['test_all']==44322,'test support')
    print('AKTIN',r['all_test']['n'],a['mixed'])


def local():
    for suffix in ('b','c'):
        doc=read('results400'+suffix)
        check(doc['seal']==read('seal400'+suffix),'seal')
        b=suffix=='b'
        n=1440 if b else 3840
        g=doc['groups']
        check(n+g.get('no_work',{}).get('n',0)==doc['seal']['cases'],'all cases')
        for field,row in doc['timing_ns'].items():
            check(row['n']==n and row['p95']>=row['median'],field)
        t=g['time/all']
        check(t['strict']<=min(t['own'],t['absolute'],t['relative']),'strict')
        for key,row in g.items():
            if not key.endswith('/all'):
                continue
            check(row['n']==n,key)
            partition(g,key[:-4],('auto','manual') if b else tuple('0123'))
            if b and not key.startswith('time'):
                check(row['right']+row['excluded']+row['unresolved']==n,key)
        if b:
            partition(g,'time',('first','second'))
            check(g['bound/all']['right']==n and g['crossing/all']['right']==1080
                  and g['level/all']['right']==360,'cause')
            check(g['time/first']['strict']+g['time/second']['strict']==1,'first read')
            check(doc['identical_conditions']==480 and
                  all(g['use/'+k]['n']==480 for k in '123'),'uses')
        else:
            check(g['inputs']==dict(n=1920,conflicts=1440,narrow=480),'matched')
            for k in ('joint','separate'):
                a=g[k+'/all']
                check(a['exact']==960 and a['excluded']==0,k)
            check(g['joint/all']['width']==2*n-960 and
                  g['separate/all']['width']-g['joint/all']['width']==480*4,'width')
            check(g['stale/all']['excluded']==2880 and t['strict']==0,'scope')
            # Reconstruct the two continuations from the complete binary design.
            cells=Counter()
            for mask in range(16):
                effects=[((mask>>i)&1, (mask>>(2+i))&1) for i in range(2)]
                for outcome in effects:
                    cells[outcome]+=120
            check(len(cells)==4 and set(cells.values())=={960},'balance')
            ambiguous=g['inputs']['conflicts']
            certain=n-2*ambiguous
            errors=sum(v//20 for v in cells.values())
            required=sum((4*v+4)//5 for v in cells.values())
            check(certain==960 and certain+ambiguous==2400,'forced cap')
            check(certain+errors==1152 and (required-certain-errors+1)//2==960,
                  'selective cap and necessary new information')
        print('local',suffix,n,t['early'],t['strict'])


if __name__=='__main__':
    guide()
    recipient()
    local()
