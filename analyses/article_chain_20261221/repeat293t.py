"""Routine-only application, with the original reset conventions for each baseline."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture277b as reset
import capture287 as continued
from score287 import LOCK as LOCK287
from support293s import HERE, new, a, ARMS, evaluate, train, record, verify_or_write, check

OUT = HERE/'repeat293t.json'
LOCK277 = '1d171c7e41211360bd69020ad9f1f475cafa496746068a562cd3ae9e8316ff3a'


def observations(job,cause,step,clear,forest):
    c = new.c
    stream = continued.base.control.inputs(job['events'],cause,step)
    state, last_read, live = c.History(),False,None
    for at,call,receipts in stream:
        read = call.method == 'GET'
        if clear and not read and last_read:
            state, live = c.History(),None
        if live is not None:
            check(call.before == live and len(receipts) == 1 and receipts[0].stamp < at)
            state = state._replace(received=receipts[0].stamp)
        kind = call.kind
        if read:
            check(live is not None)
            current = (state,c.History())
            obs = {tuple(None if x is None else x[:new.pc.WIDTH] for x in h)
                   for h in c.options((current,),at,call.method,0,kind)}
            pair = new.predict(forest,obs,kind)[0][:2]
            yield pair, obs
        result,_ = next(stream)
        live = result.after
        mark = 0 if result.status is None else 1 if 200<=result.status<300 else 2
        state = c.advance(state,at,(c.METHOD[call.method],mark,kind),0)
        last_read = read


def run(folder):
    check(a.c.digest(reset.DEST) == LOCK277 and a.c.digest(continued.DEST) == LOCK287)
    before = json.loads(reset.DEST.read_bytes())
    after = json.loads(continued.DEST.read_bytes())
    check(before['pins']==reset.pins() and after['pins']==continued.pins())
    prior,orig = reset.controls()
    jobs = json.loads(reset.old.SOURCE.read_bytes())['runs']
    check(len(jobs)==150)
    model = train(folder)
    forest = new.fit.load()
    summary = defaultdict(lambda:defaultdict(Counter))
    tables = defaultdict(lambda:defaultdict(Counter))
    for k,obj in before['normal'].items():
        cause,step = k.split('/')
        former = [r.baseline for r in reset.unpack(obj,prior['normal'][k],orig['normal'][k])]
        latter = continued.unpack(after['controls']['old/'+k])[1]
        for tag,base in [('277b',former),('287',latter)]:
            control = tag+'/'+k
            stream = (v for job in jobs for v in observations(job,cause,int(step),tag=='277b',forest))
            for x,(pair,obs) in zip(base,stream,strict=True):
                values = evaluate(model,x,pair,0,obs)
                for arm,ans in zip(ARMS,values,strict=True):
                    record(tables[control][arm],0,x,ans)
            for name,stats in tables[control].items():
                check(stats['n']==675 and stats['lost']==0)
                summary[tag][name].update(stats)
    check(len(tables)==40)
    for tag,n,e in [('277b',5220,4248),('287',8016,0)]:
        base = summary[tag]['prior']
        check((base['n'],base['correct'],base['excluded'])==(13500,n,e))
    return dict(summary=summary,conditions=tables,prior=[LOCK277,LOCK287],corporate=None,delivery=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1])),bool(sys.argv[2:])))
