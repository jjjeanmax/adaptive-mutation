"""Retrospective task-conditional phase sensitivity, no live target or output."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture455 as base
from capture455 import (c, load, require, commit, seal_digest, prepare, sequence,
                        examples, graph, edges, WIDTH, ALL)
from phase_anchored458 import Anchored, NAMES

require(len(NAMES)==len(base.NAMES))  # graph uses five all-phase masks on a loss


def fit():
    train = list(examples())
    require(len(train)==36043)
    return Anchored(train, prepare())


def capture(smoke):
    model = fit()
    blocks,pins = [],[]
    totals = Counter()
    for k,(src,_,row,rec) in enumerate(c.inputs(False)):
        frames,peak,n = graph(row,sequence(row),k,model.issue)
        totals['peak'] = max(totals['peak'],peak)
        totals['calls'] += n
        data = [src,rec['id'],frames]
        pins.append(seal_digest(data))
        blocks.append(zlib.compress(json.dumps(data,separators=(',',':')).encode(),1))
        if smoke and k==1:
            break
    require(smoke or (len(pins)==276 and totals['calls']==204786))
    return blocks,pins,dict(**totals,methods=list(NAMES),keys=len(model.table))


def score(blocks,pins):
    from score440 import bounds,render,LEN
    from score445 import permutations
    totals = {}
    source = c.inputs(False)
    for pin,blob in zip(pins,blocks,strict=True):
        data = json.loads(zlib.decompress(blob))
        src,_,row,rec = next(source)
        require(seal_digest(data)==pin and data[:2]==[src,rec['id']])
        seq = sequence(row)
        labels,_ = permutations(row,seq)
        for (t,i,e),a in zip(seq,edges(row,seq),strict=True):
            if a:
                require(a==labels[i])
        for number,method in enumerate(NAMES):
            parts = [([[a[number],b[number]] for a,b in pred],links)
                     for pred,links in data[2]]
            extent = bounds(row,parts)
            for tag in (src,'total'):
                a = totals.setdefault(tag,{}).setdefault(method,[[0]*LEN,[0]*LEN])
                for side in range(2):
                    a[side] = list(map(int.__add__,a[side],extent[side]))
    require(next(source,None) is None)
    reference = load('results455.json')['scores']
    summary = {}
    for src,by in totals.items():
        group = summary[src] = {}
        for name,extent in by.items():
            kept = group[name] = {}
            for tag,stats in render(extent).items():
                base = reference[src][name if name in reference[src] else 'prior_gap'][tag]
                kept[tag] = {k:stats[k] for k in base}
                require(kept[tag]==base if name in ('either','prior_gap') else stats['n']==base['n'])
    return summary


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    mode = sys.argv[1]
    result = HERE/'results458.json'
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal458.json').exists())
    blocks,pins,meta = capture(mode=='--smoke')
    if mode=='--smoke':
        print(meta)
        return
    seal = commit(pins,meta,'seal458.json') if mode=='--collect' else load('seal458.json')
    require(seal['blocks']==len(blocks) and seal['observations']==seal_digest(pins)
            and all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,scores=score(blocks,pins))
    if mode=='--collect':
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print({k:[v['all']['bound'][0],v['all']['miss_bound'][1]] for k,v in doc['scores']['total'].items()})


if __name__=='__main__':
    main()
