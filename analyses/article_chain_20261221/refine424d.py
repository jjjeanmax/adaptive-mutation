"""Post hoc refinements of fixed masks. No new evidence or timing."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import short424c
from capture403 import c, digest, State, require, records
from guard402b import protect
from phase_graph_closure import Closure


def run():
    expected=json.loads((HERE/'results424c.json').read_bytes())
    original=json.loads((HERE/'results408.json').read_bytes())['groups']
    arms,_,signature,data=short424c.forecast()
    seal=json.loads((HERE/'seal424c.json').read_bytes())
    require(expected['seal']==seal and signature==seal['tables'] and arms==seal['order'])
    require(digest([digest(row) for row in data])==seal['observations'])
    params=c.fit()
    tree=c.training()[0]
    graph=tree.freeze()
    robust=Closure(tree)
    summary=defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    by_record=defaultdict(lambda:defaultdict(Counter))
    signals=['mode','mode_safe','union','union_safe']
    def joint(one,two):
        return {key:(a and two[key][0],b or two[key][1]) for key,(a,b) in one.items()}

    def add(tags,masks,local):
        for loss in ('full','loss'):
            ok,ex=masks[loss,'base']
            for model in signals:
                yes,out=masks[loss,model]
                for tag in tags:
                    summary[loss][model][tag].update(n=1,correct=int(yes),excluded=int(out),
                        gained=int(yes and not ok),lost=int(ok and not yes),
                        rescued=int(ex and not out),new_exclusion=int(out and not ex))
                if model=='union_safe':
                    for tag in ('all','switch','diff'):
                        if tag in tags:
                            local[loss,tag]+=int(yes)-int(ok)
    for (name,key,lines),(s,t,truth),(u,v,rows) in zip(records(),records(True),data,strict=True):
        require((name,key)==(s,t)==(u,v))
        shift=sha256(('403/'+key).encode()).digest()[0]
        waiting=defaultdict(deque)
        local=Counter()
        for side,line in enumerate(lines):
            full,loss=State(params,graph),State(params,graph)
            state=robust.initial
            for i,((path,op,status),q,item) in enumerate(zip(line,truth[side],rows[side],strict=True)):
                prior=full.issue(i,op)[1]
                gm,pending=robust.issue(state,op)
                previous=protect(loss.issue(i,op)[0],gm)
                full.returned(op,status)
                visible=None if (i+shift)%32<4 else status
                loss.returned(op,visible)
                state=robust.finish(pending,op,visible)
                point={}
                target=1<<q
                for condition,old,choices in zip(('full','loss'),(prior,previous),item,strict=True):
                    for tag in ['base',*signals]:
                        mask=old
                        if tag!='base':
                            candidate=choices[arms.index('3/'+tag.split('_')[0])]
                            safe=not tag.endswith('_safe') or not old&1 or candidate==1
                            if safe and candidate.bit_count()==1 and old&candidate:
                                mask=candidate
                            require(mask&old==mask and (old.bit_count()>1 or old==mask))
                        point[condition,tag]=(mask==target,not mask&target)
                tags=['all',name,f'q{q}']
                if not side:
                    tags.append('routine')
                if i and truth[side][i-1]!=q:
                    tags+=['switch',f'to_q{q}']
                add(tags,point,local)
                if not side:
                    waiting[path].append((op,point))
                elif waiting[path]:
                    call,other=waiting[path].popleft()
                    require(call==op)
                    add(['pairs']+(['diff',f'pair_q{q}'] if q else []),joint(other,point),local)
        for (reg,tag),change in local.items():
            by_record[reg][tag]['more' if change>0 else 'fewer' if change<0 else 'same']+=1
    for reg,models in summary.items():
        for model,groups in models.items():
            for tag,count in groups.items():
                ref=original[tag]['full' if reg=='full' else 'closure']
                require(ref['n']==count['n'])
                require(ref['correct']+count['gained']-count['lost']==count['correct'])
                require(ref['excluded']+count['new_exclusion']-count['rescued']==count['excluded'])
                require(count['lost']==count['rescued']==0)
                if model.endswith('_safe') and (tag=='q0' or tag=='routine'):
                    require(not count['new_exclusion'])
        print(reg,by_record[reg],models['union_safe']['diff'],flush=True)
    c.verify_or_write('refine424d.json',dict(groups=summary,records=by_record))


if __name__=='__main__':
    run()
