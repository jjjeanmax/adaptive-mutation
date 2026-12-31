"""All loss offsets on the same twelve recordings. No clock claim."""
from pathlib import Path
from collections import Counter, defaultdict
import json
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from r08_425b import operation, reference, read_archive, LANES, ARMS
from burst426d import fit_gate, require, digest, train, Compatible
from phase_compatible_completion426 import Guarded


def replay(model,rule,rows,offset):
    output=[]
    for rec in rows:
        branches={lane:(model.cursor(),model.cursor(),Guarded(model,rule)) for lane in LANES}
        rank=Counter()
        lost={}
        line=[]
        for x in rec['q']:
            lane=x[3]
            n=rank[lane]
            rank[lane]+=1
            op=operation(x[1])
            if n%16==offset:
                lost[lane]=op
                line.append(None)
                continue
            prior=lost.pop(lane,None)
            base,typed,cal=branches[lane]
            v=(base.issue(n,op),typed.issue(n,op,prior=prior),cal.issue(n,op,prior=prior))
            require(v[2]==(v[1] if (v[0],v[1],op) in rule.keys else v[0]))
            line.append(v)
            require(type(x[6]) is int and x[6]//100==x[2])
            for m in branches[lane]:
                m.finish(x[6])
        output.append(line)
    return output


def assess(rows,answers,*,full=True):
    out=defaultdict(Counter)
    for rec,line in zip(rows,answers,strict=True):
        prev={}
        for x,ms,facts in zip(rec['q'],line,reference(rec),strict=True):
            lane,_,_,_,diff=facts
            for arm,idx in ARMS.items():
                q=x[idx]
                b=1<<q
                old=prev.get((lane,arm))
                changed=old is not None and old!=q
                tags=['all','q'+str(q)]
                if lane=='legit':
                    tags.append('routine')
                if changed:
                    tags.append('switch')
                    if not diff and prev[lane,'agree']:
                        tags.append('agreed_switch')
                prev[lane,arm]=q
                for tag in tags:
                    z=out[arm+'/'+tag]
                    z['n']+=1
                    if ms is None:
                        z['missing']+=1
                        continue
                    for k,m in zip(('base','typed','cal'),ms,strict=True):
                        z[k]+=m==b
                        z[k+'_ex']+=not m&b
                        z[k+'_add']+=m==b and ms[0]!=b
                        z[k+'_lost']+=ms[0]==b and m!=b
                        z[k+'_new']+=not m&b and bool(ms[0]&b)
            prev[lane,'agree']=not diff
    for z in out.values():
        for k in ('typed','cal'):
            require(z[k]==z['base']+z[k+'_add']-z[k+'_lost'])
        require(z['cal_lost']==0 and z['cal_ex']==z['base_ex']+z['cal_new'])
    if full:
        for k in ARMS:
            require(out[k+'/all']['n']==6088)
    return out


if __name__=='__main__':
    pin=json.loads((HERE/'burst426d.json').read_bytes())
    models,_,stamp=train()
    gate=fit_gate(models)
    require(stamp==pin['tables'] and digest(sorted(gate.keys))==pin['gate'])
    model=Compatible(models['3/mode'],models['3/union'])
    rows=read_archive()
    results=[]
    for offset in range(16):
        data=replay(model,gate,rows,offset)
        signature=digest(data)
        totals=assess(rows,data)
        cases=defaultdict(Counter)
        combined=defaultdict(Counter)
        for rec,answers in zip(rows,data,strict=True):
            part=assess([rec],[answers],full=False)
            for tag,z in part.items():
                combined[tag].update(z)
                cases[tag].update(n=1,added=int(z['cal_add']>0),harm=int(z['cal_new']>0),
                                  improved_clean=int(z['cal_add']>0 and not z['cal_new']))
        require(combined==totals)
        results.append(dict(offset=offset,signature=signature,counts=totals,by_record=cases))
    require(sum(v['counts']['time/all']['missing'] for v in results)==6088)
    for tag in ('time/all','order/all','time/routine','time/switch','order/switch','time/agreed_switch'):
        series=[r['counts'][tag] for r in results]
        print(tag,series[0]['n'],{k:(min(z[k] for z in series),max(z[k] for z in series))
            for k in ('base','cal','cal_add','cal_new','typed_new')})
    file=HERE/'r08_427b.json'
    if sys.argv[1:]==['--write']:
        with file.open('x',encoding='utf8',newline='\n') as f:
            json.dump(results,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    else:
        require(not sys.argv[1:] and results==json.loads(file.read_bytes()))
