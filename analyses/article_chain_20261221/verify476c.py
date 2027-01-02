"""Cross-check additional session counts and complete 476 neighbour windows."""
from collections import Counter
from copy import deepcopy
from itertools import product
from pathlib import Path
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify462 import source, require, numbers
from verify470 import digest, size, reference

REV='35602ea1a24619b2b01fccde1a17b10a0ccf1be5'
MODES=('full','hidden','none')
RULES=('recover','carry','output','union','direct','short')


def read(name,expected):
    data=json.loads((HERE/name).read_text('utf8'))
    require(digest(data)==expected,name)
    return data


def assess(doc,old,clock,compact):
    require(set(doc)=={'returns','windows','changes','other','seal'},'tables')
    require(doc['seal']['blocks']==60 and doc['seal']['rules']==list(RULES),'design')
    require(doc['other'].keys()==old['other'].keys(),'lags')
    for k,row in doc['other'].items():
        size(row,'n marked visible next h e hit error clean',k)
        require(all(row[f]==v for f,v in old['other'][k].items()),k)
        require(row['h']<=row['hit']<=row['next'] and row['e']<=row['error']<=row['next'],k)
        require(0<=row['hit']-row['clean']<=row['error'] and row['clean']+row['error']<=row['next'],k)
        prefix,lag=k.rsplit('/',1)
        if lag!='0':
            prev=doc['other'][prefix+'/'+{'50':'0','200':'50','250':'200'}[lag]]
            require(all(row[f]<=prev[f] for f in ('next','hit','error','visible')),k)
    checked=Counter()
    for s,m,r,i in product(('r04','r05','r08b_order','r08b_time'),MODES,RULES,range(6)):
        q='q'+str(i)
        k=f'{s}/{m}/{r}/{q}'
        b=f'{s}/{m}/recover/{q}'
        t=doc['returns'][k]
        checked['returns']+=1
        size(t,'n h e gain lost harm fixed diff',k)
        n,h,e,g,l,y,x,v=numbers(t,'n h e gain lost harm fixed diff')
        b0=doc['returns'][b]
        require(n==b0['n'] and h+e<=n and h==b0['h']+g-l and e==b0['e']+y-x,k)
        require(max(g+l,x+y)<=v<=n and g<=h and l<=b0['h'] and x<=b0['e'] and y<=e,k)
        require(r!='recover' or v==0,k)
        if s.startswith('r08'):
            ref=compact['groups'][s.split('_')[1]]
            c=doc['changes'][k]
            checked['changes']+=1
            size(c,'n h e',k)
            require(n==ref[q]['n'] and c['n']==ref['to_'+q]['n'],k)
            require(c['h']<=h and c['e']<=e and 0<=c['n']-c['h']-c['e']<=n-h-e,k)
        else:
            group=clock[s+'/validation']
            ref=Counter()
            for tag,counts in group.items():
                if tag.startswith('actual/') and tag.endswith('>'+str(i)):
                    ref.update(counts)
            if ref['n']==0:
                require(k not in doc['windows'],k)
                continue
            w=doc['windows'][k]
            checked['windows']+=1
            size(w,'n clean empty e',k)
            require(w['n']==ref['n'] and w['empty']==ref['no_receipt250'],k)
            require(w['clean']+w['e']<=ref['receipt250'] and w['clean']<=h and w['e']<=e,k)
    for k,n in checked.items():
        require(len(doc[k])==n,k)
    for s,m,r in product(['r08b_order','r08b_time'],MODES,RULES):
        a,b=[sum(t[f] for k,t in doc['returns'].items() if k.startswith(f'{s}/{m}/{r}/'))
             for f in ('n','diff')]
        require(a==6088 and b==sum(t['diff'] for k,t in doc['returns'].items()
                                  if k.startswith(f'r08b_order/{m}/{r}/')),s)


def main():
    doc=source('476c',REV,extra=('capture476.py','capture475.py','capture447e.py','r08_425b.py',
        '@phase_transfer476.py','@phase_echo475.py','@phase_handoff469.py',
        'results476.json','seal476.json','results_r08_425b.json','edges471.json'))
    args=(reference('476','3b80a73b9fb1db7bd1a613f9070d97446fc72979495a02ef2f195492884c707f'),
          read('edges471.json','aeb3bf1ee3735c86ced14c01845e022956a3783119ce55348aaab41d0285d0fe'),
          read('results_r08_425b.json','3cafd3d8fce8a7dd4bf1648a3e7590cb374513f58cfaab922be87d5626552558'))
    assess(doc,*args)
    edits=[('other','r05/full/carry/0','h'),('other','r05/none/recover/250','hit'),
           ('other','r06/full/carry/50','clean'),('other','r06/hidden/carry/0','next'),
           ('windows','r04/hidden/carry/q0','n'),('windows','r05/none/direct/q1','empty'),
           ('returns','r05/full/carry/q1','e'),('returns','r04/full/carry/q0','harm'),
           ('changes','r08b_order/full/carry/q3','n'),('returns','r08b_time/none/carry/q0','diff')]
    for tab,key,field in edits:
        bad=deepcopy(doc)
        bad[tab][key][field]+=1
        try:
            assess(bad,*args)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',tab,key,field))
    require(digest(doc)=='87febcae9b133fb4f7ef85ba0b6e3250f0e6d73cc796595320bdbf443e7e61cb','476c aggregate fingerprint')
    print('476c. Matched 476 first neighbour counts, 471 and R08B totals.',
          len(edits),'alterations rejected.')


if __name__=='__main__':
    main()
