"""Price the frozen selector on the same recorded inputs as experiment 133."""
from decimal import localcontext
from pathlib import Path
import sys
import time
import calibrate133b as cal
import score133 as score
from measure133b import HERE,sha,z,require,encode,decode,RestoreGate


def gated(data,gate,tape):
    new=[]
    raw=[]
    for i,(r,(rows,costs)) in enumerate(data):
        elapsed=[]
        answers=[]
        for row in rows:
            start=time.perf_counter_ns()
            code=gate.apply(row[3],row[5])
            elapsed.append(time.perf_counter_ns()-start)
            answers.append([*row[:6],code])
        saved=elapsed if tape is None else decode(tape[i])
        extra=[]
        for t,dt in zip(costs,saved,strict=True):
            require(type(dt) is int and dt>0,'selector time')
            extra.append(t+dt)
        raw.append(encode(saved))
        new.append((r,(answers,extra)))
    return new,raw


def audit(folder,archive,mode,write):
    require(sha(HERE/'selection133b.json')==cal.SEAL,'roster')
    gate=RestoreGate(frozenset(z.read('selection133b')['eligible']))
    data,last,pin=score.join(folder,archive,mode)
    stem=archive+'_'+mode+'133b_cost'
    old=None if write else z.read(stem)['ns']
    if not write:
        require(len(old)==len(data),'clock count')
    items,raw=gated(data,gate,old)
    flags=['--write'] if write else []
    z.stats.write(stem,dict(source=pin,selection=cal.SEAL,ns=raw),flags)
    out={}
    for key,pad in [('measured',0),('delay5',5000000)]:
        result=score.evaluate(items,last,archive,pad)
        results=result['results']
        results['gated']=results.pop('episode')
        if not gate.eligible:
            require(results['strict']==results['gated'] and not result['changes'],'control')
        out[key]=dict(delay=result['delay'],checks=result['criteria'],passed=result['passed'],
                      results={k:dict(total=v['totals']['application'],groups=v['all_passed'],
                                      return_hits=v['transitions']['q3_q0']['timely'],alarms=v['alarms'],
                                      exposures=v['exposures'],duration_ns=v['duration_ns'])
                               for k,v in results.items()},changes=result['changes'])
        print(archive,mode,key,out[key]['results']['gated'],result['passed'],flush=True)
    z.stats.write(archive+'_'+mode+'133b_result',dict(cost=sha(HERE/(stem+'.json')),cases=out),flags)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    require(flags in ([],['--write']) and mode in cal.MODES,'arguments')
    with localcontext() as ctx:
        ctx.prec=60
        for archive in ('r04','r06'):
            audit(Path(folder),archive,mode,bool(flags))
