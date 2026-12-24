"""Passive prefix replay, measuring only extra work added to preserved series 121."""
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import score121 as s
import order122 as order
from score121 import m, z, STEP, require, HERE, sha
from measure121 import pack, encode, decode
from phase_refresh import Refresh, PassiveRefresh, NAMES

CONTROL=('agree','renew','ten','mix','veto')
ALL=CONTROL+NAMES
FILES=('PLAN122.md','measure122.py','score121.py','order122.py',
       '../../experiments/article2-attack-state-lab-v02/phase_refresh.py')


def pins(mode):
    require(mode in order.TRACES and sha(HERE/(mode+'121_trace.json'))==order.TRACES[mode],
            'source trace')
    return {f:sha(HERE/f) for f in (*FILES,mode+'121_trace.json')}


def prefix(calls,raw,messages):
    # No times of execution, future calls, reference phases or outcome labels.
    for i,((tick,events,frame,renew,ten,ok),row) in enumerate(zip(messages,raw,strict=True)):
        require(i+4==tick and calls['ten'][i][4]==ten and calls['renew'][i][4]==renew,'base')
        top,prob=row[-2:]
        yield [tick,events,frame,renew,ten,ok,top,prob,
               calls['mix'][i][4],calls['veto'][i][4],tick==480]


def predict(rule,scope,stream,adapter=None):
    digest=sha256()
    codes=[]
    extra=[]
    for args in stream:
        start=time.perf_counter_ns()
        payload=pack(args)
        result=rule.step(scope,*z.parse(payload))
        code_row=[result[name] for name in NAMES]
        reply=pack(code_row)
        require(z.parse(reply)==code_row,'reply')
        extra.append(time.perf_counter_ns()-start)
        if adapter is not None:
            tick,events,frame,renew,_,ok,top,prob,_,_,final=args
            status='observed' if ok else 'empty_window'
            require(adapter.update(scope,tick,events,frame,renew,status,top,prob,final)
                    ==result['refresh'],'adapter')
        digest.update(payload)
        digest.update(reply)
        codes.append(code_row)
    require(scope not in rule.state and len(codes)==477,'release')
    return [digest.hexdigest(),encode(codes),encode(extra)]


def run(root,mode,write):
    dest=HERE/(mode+'122_trace.json')
    files=pins(mode)
    require(not write or not dest.exists(),'destination')
    saved=None if write else z.read(mode+'122_trace')
    require(write or (saved['mode']==mode and saved['files']==files and
            saved['names']==list(NAMES) and len(saved['runs'])==216),'binding')
    records,_=s.restore(root,mode)
    rule=Refresh()
    adapter=None if write else PassiveRefresh(m.load())
    runs=[]
    for i,(_,calls,raw,messages) in enumerate(records):
        row=predict(rule,('scope',str(i)),prefix(calls,raw,messages),adapter)
        if not write:
            require(row[:2]==saved['runs'][i][:2],'decision mismatch')
        runs.append(row)
    require(len(runs)==216 and not rule.state,'cohort')
    if write:
        with dest.open('xb') as f:
            f.write(pack(dict(mode=mode,files=files,names=list(NAMES),runs=runs)))
    else:
        require(not adapter.rule.state and not adapter.client.entries and
                not adapter.model.features.state,'live release')
    print(mode,sha(dest))


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    with localcontext() as ctx:
        ctx.prec=60
        run(Path(root),mode,bool(flags))
