"""Cross-check saved tables and bounded dynamic program. No live timing needed."""
from collections import Counter
import json
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from bounds454 import graph,prepare,BASE,ALL,c,load,require,sequence,bounds,render
from score454 import record,new_table


def direct(row,seq,k,predict,pairs):
    links = c.ref.compatibility(c.ref.direct(row),row['clients'])
    table = []
    for order in product((0,1),repeat=pairs):
        lanes = iter(v for j in order for v in (j,1-j))
        origins = [(),()]
        out = []
        for t,i,e in seq:
            if i is None or t>=row['observation_end_s']:
                continue
            actor = links[i][0]
            lane = next(lanes) if actor=='ambiguous' else c.ref.ACTORS.index(actor)
            op = c.operation(e)
            value = ALL if (k+len(out))%32<4 else predict(origins[lane],op)
            out.append((lane,[value],0,0,0))
            origins[lane] = origins[lane][-2:]+((op,e['status']),)
        require(next(lanes,None) is None)
        groups = new_table(['m'])
        record(groups,['m'],row,out)
        table.append(groups['m'])
    return table


def verify_small():
    model = prepare()
    def predict(h,op):
        return model.issue(h,h,op)[BASE]
    stats = Counter()
    for k,(src,_,row,_) in enumerate(c.inputs(False)):
        seq = sequence(row)
        edges,peak,pairs = graph(row,seq,k,predict)
        if pairs>5 or stats[pairs]>=2:
            continue
        stats[pairs] += 1
        scored = direct(row,seq,k,predict,pairs)
        bundle = render(bounds(row,edges))
        for tag,v in bundle.items():
            if tag=='unresolved':
                continue
            for key,other in (('n','n'),('available','available'),('bound','h'),('miss_bound','e')):
                totals = [s[tag][other] for s in scored]
                require(v[key]==[min(totals),max(totals)])
        if sum(stats.values())==12:
            break
    require(len(stats)==6 and sum(stats.values())==12)
    return sum(count*2**p for p,count in stats.items())


def saved():
    for name in ('454','454b','454c','454d'):
        require(load('results'+name+'.json')['seal']==load('seal'+name+'.json'))
    raw = load('results454.json')
    for scenario in ('primary','alternate'):
        for archive in raw[scenario].values():
            require(archive['headers']==archive['full'])
            for vals in archive.values():
                for x in vals.values():
                    if 'h' in x:
                        require(0<=x.get('strict_h',0)<=x['h']<=x['available']-x['e']<=x['n'])
                    else:
                        require(x['both_correct']+x['any_exclusion']<=x['n'])
    speed = load('results454d.json')
    t = speed['timing']
    require(t['new_only']-t['old_only']==t['f']['all']['timely']-t['w']['all']['timely'])
    require(sum(t['sessions'])==276)
    for arm,name in (('w','previous'),('f','compiled')):
        for key in ('n','available','timely'):
            require(t[arm]['all'][key]==sum(v[key] for s,v in t[arm].items() if s!='all'))
        for src,archive in speed[name].items():
            for tag,v in archive.items():
                ref = raw['primary'][src]['recover'][tag]
                require(0<=v.get('strict_h',0)<=v.get('h',0))
                require(all(x==ref[k] for k,x in v.items() if k!='strict_h'))
    refs = load('audit454c.json')
    require(refs['revision']==load('seal454c.json')['source'])
    for row in refs['groups'].values():
        require(row['boundary_mismatch']==row['value_mismatch']==0)
    require(load('external454.json')['calculation']['approval_lead_s']==14)
    require(load('bounds454.json')['counts']['pairs']==1160)


if __name__=='__main__':
    saved()
    print('tables verified, enumerated histories:',verify_small())
