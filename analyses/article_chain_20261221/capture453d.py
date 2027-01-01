"""Passive two-lane replay. Truth only enters the post-commit scorer."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture451 import prepare, c, commit, seal_digest, load, require
from capture440 import sequence
from phase_restore453 import Restore
from phase_factor453 import Factor
from phase_continuation451 import Rule

METHODS = ('joint','one','double','fifth','compact','wide')


def replay(seq, rule):
    streams = [Factor(rule),Factor(rule,recover=True),Factor(rule,recover=True),
               Restore(rule,recover=True),Factor(rule,recover=True),
               Factor(rule,recover=True,limit=4096)]
    serial = 0
    selected = [k for k,(_,i,_) in enumerate(seq) if i is None]
    mid = len(selected)//2
    require(len(selected)>mid+1)
    cuts = (set(),set(selected[mid:mid+1]),set(selected[mid:mid+2])) + (set(selected[4::5]),)*3
    stats = Counter()
    outputs = []
    for pos,(_,i,e) in enumerate(seq):
        if i is None:
            lane = c.ref.ACTORS.index(e['actor'])
            for j,stream in enumerate(streams):
                if pos not in cuts[j]:
                    stream.finish(serial,lane,e['status'])
            serial += 1
        else:
            op = c.operation(e)
            raw = [s.issue(serial,op) for s in streams]
            serial += 1
            require(streams[0].size==1 and raw[0]!=(0,0))
            for j in (3,4):
                if streams[j].size:
                    require(raw[j]==raw[5])
                    stats[METHODS[j]+'_same'] += 1
                else:
                    stats[METHODS[j]+'_regained'] += raw[j]!=raw[5]
            for j,(s,(a,b)) in enumerate(zip(streams,raw,strict=True)):
                x,y = raw[0]
                require(x | a == a and y | b == b)
                k = METHODS[j]
                stats[k+'_wider'] += (x,y)!=(a,b)
                stats[k+'_stopped'] += not s.size
                stats[k+'_multiple'] += s.size>1
                s.observe(serial,e['status'])
            serial += 1
            stats['scored'] += 1
            outputs.append(raw)
    require(streams[0].idle)
    for k,s,deleted in zip(METHODS,streams,cuts,strict=True):
        stats[k+'_removed'] += len(deleted)
        stats[k+'_inferred'] += s.lost
        stats[k+'_overflow'] += s.overflow
        stats[k+'_peak'] = s.peak
        require(not s.size or s.idle or max(deleted)==len(seq)-1)
        if not s.overflow:
            require(s.size>0)
    return outputs,stats


def capture(smoke):
    rule = Rule(prepare())
    blocks,pins = [],[]
    totals = Counter()
    for src,_,row,rec in c.inputs(False):
        values,stats = replay(sequence(row),rule)
        for k,value in stats.items():
            totals[k] = max(totals[k],value) if k.endswith('_peak') else totals[k]+value
        data = (src,rec['id'],values)
        pins.append(seal_digest(data))
        blocks.append(zlib.compress(json.dumps(data,separators=(',',':')).encode(),1))
        if smoke and len(blocks)==5:
            break
    return blocks,pins,dict(totals)


def score(blocks,pins,smoke,methods=METHODS):
    from score446c import score as compare
    d = compare(blocks,pins,True,policies=methods)
    if smoke:
        return d
    baseline = load('results453c.json')
    for src,table in d['archive'].items():
        for m in ('joint','one','double','fifth'):
            require(table[m]==baseline['archive'][src][m])
        for method in ('compact','wide'):
            for tag,v in table[method].items():
                a = table['joint'][tag]
                require(v['n']==a['n'])
                for what in ('bound','union','miss_bound','miss_union'):
                    require(all(x<=y for x,y in zip(v[what],a[what])))
    return d


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    blocks,pins,totals = capture(smoke)
    info = dict(methods=list(METHODS),stream=totals)
    seal = None
    if not smoke:
        if sys.argv[1]=='--collect':
            require(not (HERE/'results453d.json').exists())
            seal = commit(pins,info,'seal453d.json')
        else:
            seal = load('seal453d.json')
        require(seal['blocks']==len(blocks) and seal['observations']==seal_digest(pins)
                and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**score(blocks,pins,smoke))
    if sys.argv[1]=='--collect':
        with (HERE/'results453d.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    if not smoke:
        require(load('results453d.json')==doc)
    print(totals)


if __name__=='__main__':
    main()
