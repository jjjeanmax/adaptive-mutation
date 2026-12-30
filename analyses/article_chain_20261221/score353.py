"""Score sealed predictions against the same first reads and pairs as 324."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture353 as c
from capture353 import b,t,check,digest
import score352b as old

RULES=('own','baseline','G','R','N','after')
VERSIONS=('baseline','G','R','U','agreement')


def paired(rows,same):
    cells=defaultdict(lambda:[[],[]])
    for row in rows:
        at,user,card,v,p,y=row[:6]
        cells[(card,user) if same else card][y].append(row)
    result=Counter(pairs=0)
    for left,right in cells.values():
        for l,r in zip(sorted(left,key=lambda x:x[:6]),sorted(right,key=lambda x:x[:6])):
            result['pairs']+=1
            same_flag=l[7]==l[3][2] and r[7]==r[3][2]
            result['N_clean']+=same_flag
            for name in RULES:
                a,d=l[6][name],r[6][name]
                result[name+'_both']+=a<.5<=d
                result[name+'_reversed']+=d<.5<=a
                if name=='N':
                    result['N_clean_correct']+=same_flag and a<.5<=d
                    result['N_clean_reversed']+=same_flag and d<.5<=a
            for name in VERSIONS:
                exact=l[8][name]==r[8][name]=='exact'
                known=l[8][name]!='unknown' and r[8][name]!='unknown'
                result[name+'_exact']+=exact
                result[name+'_known']+=known
                if name in ('baseline','G','R'):
                    good=l[6][name]<.5<=r[6][name]
                    result[name+'_known_correct']+=known and good
                    result[name+'_exact_correct']+=exact and good
    return result


def score(name,data,forecasts,lookup,base,ref):
    actual=old.truth(name,forecasts)
    stats=defaultdict(Counter)
    rows=[]
    for k,(at,user,card,v,p) in forecasts.items():
        current,y=actual[k]
        _,before,prior,f,m,_=base[k]
        linked,multi,own,g,r,u,n=data[k]
        check(linked and tuple(own)==v[:2]==(f,m))
        check(g[1] is None or g[1]==r[1])
        check((not v[2]) or n>0)
        if not multi:
            check(g[1]==before and g[2]==prior)
        for tag,key,used in (g,r):
            check((tag=='unique')==(key is not None)==(used is not None))
            if key==current:
                check(used==v[2])
        rev=dict(baseline=before,G=g[1],R=r[1],U=u,
                 agreement=u if u==g[1] else None)
        status={rule:'unknown' if key is None else 'exact' if key==current else 'wrong'
                for rule,key in rev.items()}
        for group in (('verified','binary') if type(y) is int else ('verified',)):
            a=stats[group]
            a['n']+=1
            a['multi']+=multi
            a['N_prior']+=n>0
            a['N_multi']+=n>1
            a['N_transfer']+=n>0 and not v[2]
            a['actual_prior']+=v[2]
            a['disagree']+=u is not None and g[1] is not None and u!=g[1]
            for rule,detail in (('G',g),('R',r)):
                stats[group+'_'+rule][detail[0]]+=1
                if detail[1] is not None:
                    a[rule+'_flag_changed']+=detail[2]!=v[2]
            for rule,state in status.items():
                a[rule+'_'+state]+=1
                if multi:
                    a[rule+'_multi_'+state]+=1
        if type(y) is int:
            def prob(flag):
                return lookup[(f,m,int(flag))] if flag is not None else p[1]
            ps=dict(own=p[1],baseline=prob(prior),G=prob(g[2]),R=prob(r[2]),
                    N=prob(n>0),after=p[2])
            check(prob(v[2])==p[2])
            rows.append((at,user,card,v,p,y,ps,int(n>0),status))
    for rule in RULES:
        result=stats['prediction/'+rule]
        sq=0.
        for x in rows:
            y=x[5]
            prob=x[6][rule]
            sq+=(prob-y)**2
            result['correct']+=(prob>=.5)==y
            result['n']+=1
            result['true%d_pred%d'%(y,prob>=.5)]+=1
        result['brier']=round(sq/len(rows),8)
        if rule in ('own','baseline','after'):
            ref1=ref['forecast']['early_fallback' if rule=='baseline' else rule]
            check(all(result[key]==value for key,value in ref1.items()))
    for same,field in enumerate(('pairs','same_reader')):
        a=stats[field]=paired(rows,same)
        for key in ('pairs','own_both','own_reversed','after_both','after_reversed',
                    'early_fallback_both','early_fallback_reversed'):
            check(a[key.replace('early_fallback','baseline')]==ref[field].get(key,0))
        check(a['baseline_exact']==ref[field].get('both_exact',0))
    check(stats['verified']['n']==ref['verified']['n'])
    return stats


def run():
    oldseal=json.loads(b.SEAL.read_bytes())
    seal=json.loads(c.SEAL.read_bytes())
    check(oldseal['inputs']==b.pins() and seal['inputs']==c.pins())
    prior=json.loads((HERE/'results352b.json').read_bytes())
    parts,lookup=old.old_predictions()
    check(len(lookup)==8)
    results={}
    for name in t.NAMES[1:]:
        check(digest(c.dest(name))==seal['files'][name]['sha256'])
        check(digest(b.dest(name))==oldseal['files'][name]['sha256'])
        data=json.loads(zlib.decompress(c.dest(name).read_bytes()))
        base=json.loads(zlib.decompress(b.dest(name).read_bytes()))
        check(data.keys()==base.keys() and len(data)==seal['files'][name]['n'])
        result=results[name]=score(name,data,parts[name],lookup,base,prior[name])
        print(name,result['verified']['G_exact'],result['pairs']['N_both'],flush=True)
    check(c.pins()==seal['inputs'])
    b.save(HERE/'results353.json',(json.dumps(results,sort_keys=True,indent=2)+'\n').encode())


if __name__=='__main__':
    run()
