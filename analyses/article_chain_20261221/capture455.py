"""Evaluate alternate complete assignment histories without picking a winner."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture454 import c, load, require, commit, seal_digest, prepare, sequence
from capture447e import split
from phase_neighbour455 import Neighbourhood, NAMES, WIDTH, ALL


def examples():
    # Keep positional gaps instead of connecting previously unrelated turns.
    for name,key,row,lines in split(True):
        require(name in ('r04','r05'))
        for actor,records in zip(c.ref.ACTORS,lines,strict=True):
            replies = [e for e in row['clients'] if e['actor']==actor]
            times = [e['time_s'] for e in replies]
            h = ()
            cursor = 0
            for r in records:
                j = bisect_right(times,r[7])
                require(cursor<=j<len(replies) and replies[j]['status']==r[4])
                h = (h+(None,)*(j-cursor))[-WIDTH:]
                op = c.a.operation(r)
                if None not in h:
                    yield h,op,r[6]
                h = h[1-WIDTH:]+((op,r[4]),)
                cursor = j+1


def fit():
    train = list(examples())
    require(len(train)==36043)
    return Neighbourhood(train,prepare())


def edges(row,seq):
    # The archive association supplies branches of the sensitivity study.
    # No phase, reason, timing plan or truth flag is read in this routine.
    links = c.ref.compatibility(c.ref.direct(row),row['clients'])
    pending = False
    for t,i,e in seq:
        if i is None or t>=row['observation_end_s']:
            yield ()
        elif links[i][0] in c.ref.ACTORS:
            require(not pending)
            yield ((0,c.ref.ACTORS.index(links[i][0]),0),)
        elif not pending:
            pending = True
            yield ((0,0,0),(0,1,1))
        else:
            pending = False
            yield ((0,1,0),(1,0,0))
    require(not pending)


def graph(row,seq,k,predict):
    states = {(0,(),()):0}
    out,j,peak = [],0,1
    for (_,_,e),choices in zip(seq,edges(row,seq),strict=True):
        if not choices:
            out.append(((),[(v,0,v) for v in states.values()]))
            continue
        op = c.operation(e)
        pred,links,new = [],[],{}
        for (src,h0,h1),index in states.items():
            require(index==len(pred))
            pred.append([predict(h,op) if (j+k)%32>=4 else (ALL,)*len(NAMES)
                         for h in (h0,h1)])
            for old,lane,token in choices:
                if old!=src:
                    continue
                h = [h0,h1]
                h[lane] = h[lane][1-WIDTH:]+((op,e['status']),)
                key = (token,*h)
                target = new.setdefault(key,len(new))
                links.append((index,lane,target))
        require(new and links)
        out.append((pred,links))
        states = new
        peak = max(peak,len(states))
        j += 1
    require(all(s==0 for s,_,_ in states))
    return out,peak,j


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
    reference = load('bounds454.json')['scores']
    summary = {}
    for src,by in totals.items():
        group = summary[src] = {}
        for name,extent in by.items():
            kept = group[name] = {}
            for tag,stats in render(extent).items():
                base = reference[src][tag]
                kept[tag] = {k:stats[k] for k in base}
                require(kept[tag]==base if name=='returns' else stats['n']==base['n'])
    return summary


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    mode = sys.argv[1]
    result = HERE/'results455.json'
    if mode=='--collect':
        require(not result.exists() and not (HERE/'seal455.json').exists())
    blocks,pins,meta = capture(mode=='--smoke')
    if mode=='--smoke':
        print(meta)
        return
    seal = commit(pins,meta,'seal455.json') if mode=='--collect' else load('seal455.json')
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
