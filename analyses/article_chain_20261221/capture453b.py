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
from phase_stream453 import Stream, MASKS, UNRESOLVED
from phase_continuation451 import Rule

METHODS = ('old','joint','returns','audit','gap')


def replay(seq, rule):
    streams = (Stream(rule), Stream(rule,collapse=True), Stream(rule,collapse=True))
    serial = 0
    selected = [k for k,(_,i,_) in enumerate(seq) if i is None]
    removed = selected[len(selected)//2] if selected else len(seq)
    stats = Counter()
    outputs = []
    for pos,(_,i,e) in enumerate(seq):
        if i is None:
            lane = c.ref.ACTORS.index(e['actor'])
            for j,stream in enumerate(streams):
                if j==2 and pos==removed:
                    continue
                require(stream.finish(serial,lane,e['status'])==(j!=2 or pos<removed))
            serial += 1
        else:
            op = c.operation(e)
            raw = [s.issue(serial,op) for s in streams]
            serial += 1
            if pos<removed:
                require(raw[1]==raw[2])
            else:
                require(raw[2]==UNRESOLVED)
                stats['after'] += 1
            answers = []
            for n,m in ((0,'joint'),(1,'joint'),(1,'returns'),(1,'audit'),(2,'joint')):
                idx = MASKS.index(m)
                x,y,both = (g[idx] for g in raw[n])
                require(0 < both == (x|y) <= 63)
                answers.append((x,y))
            outputs.append(answers)
            stats['changed'] += answers[0]!=answers[1]
            for j,s in enumerate(streams):
                require(s.observe(serial,e['status'])==(j!=2 or pos<removed))
            serial += 1
    old,new,_ = streams
    require(old.idle and new.idle and old.singletons==new.singletons)
    stats.update(ambiguous=old.ambiguous,singletons=old.singletons,
                 no_next=int(stats['after']==0), sessions=1, total=len(outputs))
    return outputs,stats


def capture(smoke):
    rule = Rule(prepare())
    blocks,pins = [],[]
    totals = Counter()
    for src,_,row,rec in c.inputs(False):
        values,stats = replay(sequence(row),rule)
        totals.update(stats)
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
    prev = load('results451b.json')['metrics']['test']
    for src,table in d['archive'].items():
        cut = d['cuts'][src]
        for name,cells in table.items():
            n,h,e = (cut['disputed_pairs'][k] for k in ('n',name+'_h',name+'_e'))
            require(0<=h<=n-e and 0<=e<=n)
            for tag,v in cells.items():
                require(v['n']==table['old'][tag]['n'])
                for attr in ('bound','union'):
                    require(v[attr][0]>=0 and v['miss_'+attr][0]>=0)
                    require(v[attr][1]+v['miss_'+attr][0]<=v['n'][1])
    totals = d['archive']['total']
    cut = d['cuts']['total']
    require(cut['disputed_pairs']['n']==1160 and cut['gap']['n']==6227)
    a,u = totals['old']['all'],totals['old']['unresolved']
    # Uniquely aligned requests contribute a fixed term on either path.
    require(a['n']==[204786]*2 and u['n']==[2320]*2)
    for k,i in (('bound',1),('miss_bound',2)):
        require([a[k][j]-u[k][j] for j in (0,1)]==[prev['all']['joint'][i]]*2)
    require([cut['gap'][k] for k in ('n','old_h','old_e')]==prev['gap']['joint'])
    return d


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    blocks,pins,totals = capture(smoke)
    info = dict(methods=list(METHODS),stream=totals)
    seal = None
    if not smoke:
        if sys.argv[1]=='--collect':
            require(not (HERE/'results453b.json').exists())
            seal = commit(pins,info,'seal453b.json')
        else:
            seal = load('seal453b.json')
        require(seal['blocks']==len(blocks) and seal['observations']==seal_digest(pins)
                and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**score(blocks,pins,smoke))
    if sys.argv[1]=='--collect':
        with (HERE/'results453b.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    if not smoke:
        require(load('results453b.json')==doc)
    print(totals,doc['cuts']['total'].get('disputed_pairs'))


if __name__=='__main__':
    main()
