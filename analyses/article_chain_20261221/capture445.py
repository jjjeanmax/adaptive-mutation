"""Status-hidden phase estimates at each registration, fixed before scoring."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture442c import c,commit,load,seal_digest,require,setup,notice,sequence
from phase_completion_context445 import Context, Stream, RULES


def training(cls=Context):
    learner = cls()
    summary = Counter()
    for name,_,row,rec in c.inputs(True):
        require(name in ('r04','r05'))
        for role in c.ref.ACTORS:
            times = sorted(x['time_s'] for x in row['clients'] if x['actor']==role)
            history,prev = (),0
            for r in rec['rows']:
                if r[5] != role:
                    continue
                count = bisect_right(times,r[7])
                require(count>=prev)
                history = (history + (None,)*(count-prev))[-3:]
                op = c.a.operation(r)
                learner.add(history,op,r[6])
                summary['training'] += 1
                summary['partial'] += int(None in history)
                history = history[-2:]+(op,)
                prev = count+1
    require(summary==dict(training=37936,partial=974))
    model = setup()[0]
    return (model,learner.freeze(model)),dict(summary)


def trace(row,params,flip=0,*,rules=RULES,validate=None):
    stream = Stream(*params,rules=rules)
    out = []
    for _,i,e in sequence(row):
        if i is None:
            stream.returned(c.ref.ACTORS.index(e['actor']) ^ flip)
        else:
            if validate:
                validate(e)
            answers = stream.issue(c.operation(e))
            if flip:
                answers = tuple((b,a) for a,b in answers)
            out.append(answers)
            stream.observe(notice(row,e))
    stream.check_end()
    return out


def capture(smoke,*,cls=Context,rules=RULES,validate=None):
    params,summary = training(cls)
    pins, blocks = [],[]
    totals = Counter()
    seen = set()
    for name,_,row,rec in c.inputs(False):
        out = trace(row,params,rules=rules,validate=validate)
        if name not in seen:
            require(out==trace(row,params,1,rules=rules,validate=validate))
            seen.add(name)
        totals['all'] += len(c.calls(row))
        totals['with_tail'] += len(out)
        bundle = (name,rec['id'],out)
        pins.append(seal_digest(bundle))
        blocks.append(zlib.compress(json.dumps(bundle,separators=(',',':')).encode(),1))
        if smoke and len(pins)==5:
            break
    require(smoke or (len(pins)==276 and totals['all']==204786))
    return pins,blocks,dict(methods=list(rules),**summary,**totals)


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    pins, blocks, info = capture(smoke)
    if smoke:
        seal = None
    elif sys.argv[1]=='--collect':
        require(not (HERE/'results445.json').exists())
        seal = commit(pins,info,'seal445.json')
    else:
        seal = load('seal445.json')
        require(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins))
        require(all(seal[k]==v for k,v in info.items()))
    from score445 import score
    doc = dict(seal=seal,**score(blocks,pins,smoke))
    if sys.argv[1]=='--collect':
        with (HERE/'results445.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    if not smoke:
        require(load('results445.json')==doc)
    print(info,doc['groups']['total']['backoff']['unresolved'])


if __name__=='__main__':
    main()
