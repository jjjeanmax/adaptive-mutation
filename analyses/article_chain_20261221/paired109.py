"""Verify attribution and evaluate supplemental filtered histories on common and measured clocks."""
from collections import Counter
import sys
from pathlib import Path
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score109 as s
import couple109 as trial
from score109 import read, sha, stats, require, HERE, p, METHODS, pack
from verify109 import ordered


def independent(items):
    # Rebuild the bipartite graph by walking backwards from responses.
    edges=[]
    claims=Counter()
    for j,(_,target,_,out,_) in enumerate(items):
        if out['source']!='http':
            continue
        for i in range(j):
            _,origin,_,src,_=items[i]
            dt=int(out['received_s']*1e9)-int(src['received_s']*1e9)
            if not 0<dt<=100_000:
                continue
            if src['source']=='auth':
                legal=out['method']=='POST' and out['status']==(200 if src['success'] else 401)
            elif src['source']=='flow':
                legal=out['bytes']==src['bytes'] and out['status']==200
            else:
                legal=False
            if legal:
                claims.update((i,j))
                edges.append((i,j,origin!=target))
    return {int(items[k][0]) for i,j,changed in edges if changed and claims[i]==claims[j]==1
            for k in (i,j)}


def checked(pair,n,mode,saved):
    j,counts,pin,methods,raw=saved
    require(n==j and len(methods)==2,'index')
    batches,flips=trial.packets(n,pair,mode)
    masked=set()
    proof=sha256()
    view=trial.Checked(n)
    for i,batch in enumerate(batches):
        masked.update(independent(batch))
        for row in view.intake(i+4,batch):
            proof.update(pack(row))
    require(proof.hexdigest()==pin and masked==view.skipped and view.totals(flips)==counts,
            'independent consistency')
    return p.decode(raw),methods,counts


def rebuild(rows,pins,common):
    values=[]
    for i,pin in enumerate(pins):
        require(set(pin)==set(METHODS),'methods')
        seq,times,_=s.timed([r[:2]+r[2+i] for r in rows])
        order={}
        for m in METHODS:
            a=s.old.replay(seq,times,m,pin[m],selector=s.select)
            b=s.old.replay(seq,common,m,pin[m],selector=s.select)
            order[m]=(a,b)
        values.append(order)
    require(len(values)==2,'two tasks')
    return values


def compare(folder,mode):
    raw=read(mode+'109_trace')
    require(raw['mode']==mode and raw['files']=={k:sha(HERE/k) for k in trial.PINS},'source')
    refname='split' if mode=='unchanged' else 'shared'
    require(sha(HERE/(refname+'109_trace.json'))==read('verify109_result')['traces'][refname],
            'changed control')
    control=read(refname+'109_trace')
    prepared=[]
    clocks=[]
    totals=Counter()
    for n,(pair,ref,saved) in enumerate(zip(ordered(folder),control['runs'],raw['runs'],strict=True)):
        rows,methods,counts=checked(pair,n,mode,saved)
        require(n==ref[0] and counts['seen']==ref[1]['seen'],'pair')
        if mode=='checked':
            require(counts['moved']==ref[1]['changed'],'error draw')
        before=p.decode(ref[4])
        _,common,_=s.timed([r[:2]+r[2] for r in before])
        a=rebuild(before,ref[3],common)
        b=rebuild(rows,methods,common)
        totals.update(counts)
        prepared.append((pair,a,b))
        clocks.extend(r[1] for r in rows)
    require(len(prepared)==108,'population')
    outputs={}
    for m in METHODS:
        views={}
        for name,which,clock,pad in [('raw',2,0,0),('common',2,1,0),('delay5',2,0,s.PAD),
                                     ('reference',1,0,0)]:
            data=[]
            for item in prepared:
                pair=item[0]
                data.append((pair[0]['profile'],[stats.reference(row) for row in pair],
                             [row['scenario']==0 for row in pair],
                             [{m:v[m][clock]} for v in item[which]]))
            views[name]=s.per_method(data,m,pad)
        require(views['reference']==read(refname+'109_result')['results'][m]['0'],'control')
        del views['reference']
        outputs[m]=views
    clocks.sort()
    size=len(clocks)
    return dict(counts=totals,results=outputs,control=refname,trace=sha(HERE/(mode+'109_trace.json')),
                times=dict(n=size,median_twice_ns=sum(clocks[size//2-1:size//2+1]),
                           p99_ns=clocks[(99*size+99)//100-1],max_ns=clocks[-1]))


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    require(mode in trial.OPTIONS,'bad mode')
    result=compare(Path(folder),mode)
    print(mode,result['counts'])
    for name in METHODS:
        a=result['results'][name]['raw']
        print(name,a['totals']['hit'],a['totals']['wrong'],a['alerts'],a['passed'])
    stats.write(mode+'109_result',result,flags)
