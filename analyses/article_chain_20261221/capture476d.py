"""Replay the same loss rate at every offset, forecast before each outcome."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture476 import models, require, commit, seal_digest, load, sources
from capture471 import cases, series
from capture476c import passive, read_archive, reference, ARMS, LANES
from phase_gap476d import Gap

RULES=Gap.MODES
MODES=('full','none','drop0','drop1','drop2','drop3','drop4')


def inputs(smoke):
    for key,row,lines in series(smoke):
        _,items=cases(row,lines)
        yield key[0], [[(op,k) for op,k,_ in line] for line,_ in items], items
    if not smoke:
        for r in read_archive():
            streams=passive(r)
            yield 'r08b', [[(op,k) for a,op,k in streams if a==lane] for lane in LANES], r


def simulate(line,model,m):
    cursors=[model.start(rule) for rule in RULES]
    buf=bytearray()
    for i,(op,k) in enumerate(line):
        for x in cursors:
            buf.append(x.begin(op))
        code=None if m=='none' or m=='drop'+str(i%5) else k
        for x in cursors:
            x.finish(code)
    return buf.hex()


def capture(smoke):
    tables=models()
    model=Gap(tables[0],tables[1],[line for _,line in sources()])
    rows,pins=[],[]
    for src,lines,_ in inputs(smoke):
        pred={m:[simulate(line,model,m) for line in lines] for m in MODES}
        pins.append(seal_digest((src,lines,pred)))
        rows.append(pred)
    require(len(rows)==(3 if smoke else 336))
    return rows,pins


def score(rows,pins,smoke):
    stats=defaultdict(Counter)
    changes=defaultdict(Counter)
    width=len(RULES)
    for pred,pin,(src,lines,raw) in zip(rows,pins,inputs(smoke),strict=True):
        require(pin==seal_digest((src,lines,pred)))
        if src=='r08b':
            require(len(list(reference(raw)))==sum(map(len,lines)))
            labels={src+'_'+name:[[x[pos] for x in raw['q'] if x[3]==lane]
                                  for lane in LANES] for name,pos in ARMS.items()}
        else:
            labels={src:[[q for _,q in times] for _,times in raw]}
        for name,truth in labels.items():
            for m,lanes in pred.items():
                dest=[[stats[f'{name}/{m}/{rule}/q{q}'] for rule in RULES] for q in range(6)]
                for lane,facts in zip(lanes,truth,strict=True):
                    masks=bytes.fromhex(lane)
                    require(len(masks)==width*len(facts))
                    for j,q in enumerate(facts):
                        target=1<<q
                        old=masks[j*width+1]
                        switch=j>0 and facts[j-1]!=q
                        for i,x in enumerate(dest[q]):
                            v=masks[j*width+i]
                            x['n']+=1
                            x['h']+=int(v==target)
                            x['e']+=int(not v&target)
                            if v!=old:
                                x['diff']+=1
                                x['gain']+=int(v==target and old!=target)
                                x['lost']+=int(v!=target and old==target)
                                x['harm']+=int(not v&target and old&target!=0)
                                x['fixed']+=int(v&target!=0 and not old&target)
                            if switch:
                                y=changes[f'{name}/{m}/{RULES[i]}/q{q}']
                                y['n']+=1
                                y['h']+=int(v==target)
                                y['e']+=int(not v&target)
    return dict(by={k:v for k,v in stats.items() if v},changes=changes)


def audit(doc,smoke=False):
    for k,x in doc['by'].items():
        src,m,r,q=k.split('/')
        old=doc['by'][f'{src}/{m}/carry/{q}']
        require(x['n']==old['n'] and x['h']+x['e']<=x['n'])
        require(x['h']-old['h']==x.get('gain',0)-x.get('lost',0))
        require(x['e']-old['e']==x.get('harm',0)-x.get('fixed',0))
        if m=='full' and r!='base':
            require(not x.get('diff',0))
    if not smoke:
        for m in MODES:
            for rule in RULES:
                counts=Counter()
                for k,v in doc['by'].items():
                    src,a,b,q=k.split('/')
                    if a==m and b==rule:
                        counts[src if src.startswith('r08') else 'old']+=v['n']
                require(counts==dict(old=231656,r08b_time=6088,r08b_order=6088))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result=HERE/'results476d.json'
    mode=sys.argv[1]
    create,smoke=mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        saved=load(result.name)
        require(saved['seal']==load('seal476d.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal476d.json').exists())
    rows,pins=capture(smoke)
    seal={}
    if not smoke:
        meta=dict(rules=list(RULES),modes=list(MODES))
        seal=commit(pins,meta,'seal476d.json') if create else load('seal476d.json')
        require(seal['blocks']==len(pins)==336 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc=dict(seal=seal,**score(rows,pins,smoke))
    audit(doc,smoke)
    if smoke:
        print('Technical check passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('476d rechecked all offsets on 336 sessions.')


if __name__=='__main__':
    main()
