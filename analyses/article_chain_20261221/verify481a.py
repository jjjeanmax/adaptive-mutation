"""Rebuild 481A selection and check published aggregates offline.

No model or raw input is loaded. The sealed per-session observations
cannot be recovered from aggregate counts.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify_memory457 import FOLDER, frozen, git, read, require
from verify462 import numbers
from verify470 import digest, reference, size
from verify480c import joint, total

SEAL='19e9dc17f3f2e1b7b9992626e9ba8ccda01e295f'
FIX='84609bf35961a4c1b8f7fcbfd3b54d1b3093a7ad'
FP='6fcb921cb8b977ba9f6fbcbf182a8888cc046085dec029b90d85b55dfabe6510'
RULES='defer direct9 joint net union'.split()
SOURCES=('r04','r05','r06','r08b_order','r08b_time')
MOVE='gain loss fixed harm'
NHE='n h e'


def sources():
    d=frozen('481a',['PLAN481A.md','@phase_cross481a.py',
        '@tests/test_phase_cross481a.py','@phase_handoff469.py','@phase_scope467.py',
        '@phase_pending467b.py','@phase_recency480c.py','capture480c.py',
        'capture480b.py','capture479c.py','results480c.json'])
    program=d['seal']['program']
    for rev,parent in [(SEAL,program),(FIX,SEAL)]:
        require(git('rev-parse',rev+'^').decode().strip()==parent,rev)
    git('merge-base','--is-ancestor',FIX,'HEAD')
    name=FOLDER+'seal481a.json'
    require(git('show',SEAL+':'+name)==read(name).encode(),name)
    path=FOLDER+'capture481a.py'
    original=git('show',program+':'+path).decode()
    fixed=git('show',FIX+':'+path).decode()
    require(git('show',SEAL+':'+path).decode()==original and fixed==read(path),path)
    # Reverse exactly the permitted changes to audit() and main(). No waiver
    # for prediction, scoring, training, or the two common baseline checks.
    prefix,after=fixed.split('def audit(d):')
    for new,old in [
        ("            # Only these two rules are unchanged. In 480c union meant\n"
         "            # defer | fallback, here it means defer | direct9.\n"
         "            if k.split('/')[1] in ('defer','direct9'):",
         "            if k.split('/')[1] in RULES:"),
        ("            x=Counter(x)\n            y=Counter(d[section][f'{src}/defer/{q}'])",
         "            y=d[section][f'{src}/defer/{q}']"),
        (",['--resume']",""),
        ("    if mode=='--resume':\n        require(not result.exists() and (HERE/name).is_file())\n",""),
        ("    if create or mode=='--resume':","    if create:")]:
        require(after.count(new)==1,new)
        after=after.replace(new,old)
    require(prefix+'def audit(d):'+after==original,'unreviewed change')
    return d


def decode(key):
    op,x,y=key.split('/')
    a,b=int(x),int(y)
    require(len(op)==1 and a in (1,2,4,8,16,32) and 1<=b<=63 and a!=b,key)
    return [op,a,b]


def choose(train):
    stats=train['stats']
    require(len(stats)==2 and train['rules']==RULES,'folds')
    winners={'joint':[],'net':[]}
    for fold,expected in zip(stats,[(10,148),(11,69)]):
        require((len(fold),total(fold.values())['n'])==expected,'train disagreements')
        good,balanced=set(),set()
        for key,x in fold.items():
            _,a,b=decode(key)
            require(b.bit_count()==1,key)
            first=' '.join('first_'+k for k in MOVE.split())
            size(x,'n '+MOVE+(' '+first if 'first_gain' in x else ''),key)
            g,l,f,h=numbers(x,MOVE)
            u,v,w,z=numbers(x,first)
            require((g,l,u,v)==(f,h,w,z) and g+l<=x['n'] and u<=g and v<=l,key)
            if g>0 and not (h or l):
                good.add(key)
            if g-l>0 and f-h>=0 and u-v>=0 and w-z>=0:
                balanced.add(key)
        winners['joint'].append(good)
        winners['net'].append(balanced)
    selected={r:left & right for r,(left,right) in winners.items()}
    for r,keys in selected.items():
        require(train[r]==sorted(map(decode,keys)),r)
    require(selected['joint']=={'C/8/1','X/2/1'} and
            selected['net']==selected['joint']|{'G/2/1'},'switches')
    return selected


def conflicts(d,selected):
    changes=defaultdict(Counter)
    counts=Counter()
    for tag,row in d['conflict'].items():
        src,key=tag.split('/',1)
        op,a,b=decode(key)
        size(row,'n left right joint net',tag)
        n,l,r=numbers(row,'n left right')
        require(n>0 and l+r<=n and src in SOURCES,tag)
        counts[src]+=n
        for rule,keys in selected.items():
            require(row[rule]==n*int(key in keys),tag)
        for rule in RULES[1:]:
            if rule in selected and key not in selected[rule]:
                continue
            x=changes[src,rule,a.bit_length()-1]
            x['loss']+=l
            x['harm']+=l*int(rule!='union' and not a&b)
            if b.bit_count()==1:
                y=changes[src,rule,b.bit_length()-1]
                y['gain']+=r*int(rule!='union')
                y['fixed']+=r
            else:
                # The only non-singleton disagreement is q0 -> {q0,q1}.
                # n-left bounds possible new q1 memberships. This upper
                # bound is attained in the summary (also in 480c for R06).
                require(key=='G/1/3' and not r,tag)
                changes[src,rule,1]['fixed']+=n-l
    require(counts==dict(zip(SOURCES,(32,257,756,2,2))),'disagreements')
    for src,r,q in product(SOURCES,RULES,range(6)):
        k=f'{src}/{r}/q{q}'
        require(numbers(d['by'][k],MOVE)==numbers(changes[src,r,q],MOVE),k)


def compare(rows,tag):
    ref=Counter(rows['defer'])
    n=ref['n']-ref['empty']
    require(ref['h']+ref['e']==n and not any(numbers(ref,MOVE)),tag)
    for r,x in rows.items():
        size(x,'n empty' if not n else NHE+' '+MOVE+(' empty' if ref['empty'] else ''),tag)
        require(numbers(x,'n empty')==numbers(ref,'n empty'),tag)
        h,e,g,l,f,a=numbers(x,'h e '+MOVE)
        require(h+e<=n and h-ref['h']==g-l and e-ref['e']==a-f,tag)
        require(g<=f<=ref['e'] and a<=l<=ref['h'] and g<=h and a<=e,tag)
        if r in ('joint','net'):
            require(g==f and l==a,tag)
    for field in MOVE.split():
        u,v,w=[rows[r].get(field,0) for r in ('joint','net','direct9')]
        require(u<=v<=w,tag)
    _,l,f,_=numbers(rows['direct9'],MOVE)
    require(numbers(rows['union'],MOVE)==(0,l,f,0),tag)


def validate(d,old,base,seal):
    require(set(d)==set('by conflict entry matched parts seal seen sessions training'.split()),'tables')
    require(d['seal']==seal and seal['rules']==RULES and seal['blocks']==336 and
            d['seen']==dict(r04=36,r05=72,r06=216,r08b=12),'design')
    selected=choose(d['training'])
    require(digest(d['training'])==seal['training'],'sealed training')
    for name,length in [('by',150),('entry',90),('sessions',25),('parts',45),('matched',30)]:
        require(len(d[name])==length,name)
        for k,r in old[name].items():
            if k.split('/')[1] in RULES[:2]:
                require(d[name][k]==r,(name,k,'480c'))
    conflicts(d,selected)
    groups={'by':{s:range(6) for s in SOURCES},'entry':{s:range(6) for s in SOURCES[:3]},
            'parts':{'prior':range(6),'new':(0,1),'counter':(1,)}}
    for tab,parts in groups.items():
        for src,phases in parts.items():
            for q in phases:
                data={r:d[tab][f'{src}/{r}/q{q}'] for r in RULES}
                compare(data,(tab,src,q))
                if tab=='parts':
                    continue
                ref=base[tab][f'{src}/none/defer/q{q}']
                if tab=='by':
                    require(numbers(data['defer'],NHE)==numbers(ref,NHE),(src,q))
                else:
                    require(numbers(data['defer'],NHE)==numbers(ref,'n h250 e250')
                            and data['defer'].get('empty',0)==ref['n']-ref.get('before',0),(src,q))
                    require(data['joint']==data['net']==data['defer'],(src,q,'early'))
    for src,r in product(SOURCES,RULES):
        x=summary(d,'by',src,r)
        y=d['sessions'][f'{src}/{r}']
        size(y,'n new_errors worse lost',(src,r))
        n,a,w,l=numbers(y,'n new_errors worse lost')
        require(x['n']==(14187,48783,168686,6088,6088)[SOURCES.index(src)]
                and n==d['seen'][src[:4]],src)
        require(w<=a<=min(n,x['harm']) and bool(a)==bool(x['harm']) and
                l<=min(n,x['loss']) and a-w<=x['fixed'],(src,r))
        require((w or x['harm']<=x['fixed']) and (l or x['loss']<=x['gain']),(src,r))
        if r in ('defer','joint','net'):
            require(w==l,(src,r))
        if r=='union':
            require(l>=d['sessions'][src+'/direct9']['new_errors'],src)
    for r in RULES:
        windows=total(summary(d,'entry',s,r) for s in SOURCES[:3])
        require(numbers(windows,'n empty')==(3599,939),r)
        for q in range(1,6):
            entry=Counter(d['entry'][f'r06/{r}/q{q}'])
            linked=total(d['parts'][f'{kind}/{r}/q{q}'] for kind in
                         (('prior','new') if q==1 else ('prior',)))
            require(entry['n']-entry['empty']==linked['n'] and
                    numbers(entry,'h e '+MOVE)==numbers(linked,'h e '+MOVE),(r,q,'window'))
        for kind,n in [('prior',1802),('new',106)]:
            a=d['parts'][f'{kind}/{r}/q0']
            others,p=Counter(),Counter()
            for q in (range(1,6) if kind=='prior' else [1]):
                k=f'{kind}/{r}/q{q}'
                z=d['matched'][k]
                size(z,NHE,k)
                y=d['parts'][k]
                require(z['n']==y['n'] and z['h']<=y['h'] and y['e']<=z['e']<=y['n']-z['h'],k)
                if r=='union':
                    for side in RULES[:2]:
                        prev=d['matched'][f'{kind}/{side}/q{q}']
                        require(z['h']<=prev['h'] and z['e']<=prev['e'],k)
                others.update(y)
                p.update(z)
            require(n==p['n'],(kind,r))
            joint(a,others,p,(kind,r))
            if kind=='new':
                other=d['parts'][f'counter/{r}/q1']
                require(other['n']==n and a['h']==other['e'] and a['e']==other['h'],r)
                require(others['h']==n and numbers(a,NHE)==numbers(p,NHE),r)


def summary(d,tab,src,r):
    return total(x for k,x in d[tab].items() if k.startswith(f'{src}/{r}/'))


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    d=sources()
    old=reference('480c','da4a6b6eec5d25327d889daeb9468ae94aef26ecdcb1417019c13b0cb37f9ac8')
    base=reference('479c','db49bcc5ec4038eb7ab18e516cf9a2723072529ed44e0fcf25d1ead7e8c06215')
    validate(d,old,base,d['seal'])
    edits=[('seal','blocks'),('training','stats',0,'C/8/1','loss'),
           ('training','stats',1,'X/2/1','gain'),('training','joint',0,1),
           ('training','net',1,1),('conflict','r06/X/2/1','left'),
           ('conflict','r05/G/2/1','net'),('by','r06/direct9/q3','e'),
           ('by','r06/defer/q0','h'),('by','r05/joint/q0','gain'),
           ('by','r08b_order/net/q1','harm'),('entry','r04/joint/q0','empty'),
           ('entry','r05/union/q1','loss'),('matched','new/net/q1','e'),
           ('parts','counter/joint/q1','h'),('sessions','r06/joint','worse'),
           ('sessions','r08b_time/direct9','n'),('matched','prior/defer/q4','e')]
    for path in edits:
        bad=deepcopy(d)
        row=bad
        for field in path[:-1]:
            row=row[field]
        row[path[-1]]+=1
        try:
            validate(bad,old,base,d['seal'])
        except ValueError:
            continue
        raise ValueError(('accepted alteration',path))
    require(digest(d)==FP,'481a aggregate')
    print('481a: two folds, 336 sessions, 3599 transitions,',len(edits),'alterations rejected.')
    print('rule R06 H E fixed harm entry-H/E prior-H/E constructed-H/E R04/R05/R08B-order/time harm')
    for r in RULES:
        print(r,*numbers(summary(d,'by','r06',r),'h e fixed harm'),
              *(numbers(summary(d,tab,src,r),'h e') for tab,src in
                [('entry','r06'),('matched','prior'),('matched','new')]),
              *(summary(d,'by',s,r)['harm'] for s in SOURCES if s!='r06'))


if __name__=='__main__':
    main()
