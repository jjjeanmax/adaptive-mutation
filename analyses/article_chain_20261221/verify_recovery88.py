"""Recompute all dense answers from fixed weights and the source archives."""
from bisect import bisect_left
from measure88 import (HERE,MODELS,KIND,Path,sys,json,model_and_stream,stream,check,runs,DENSE)
from phase_replay.recovery_fit import SOURCES,threadpool_limits,sha


def verify(records,name):
    head,state = model_and_stream(name)
    trace = HERE/(name+'88_trace.json')
    log = json.loads(trace.read_bytes())
    check((log['kind'],log['model'],log['selection'])==(KIND,name,MODELS[name]),'trace version')
    count = 0
    for r,(rid,obs) in zip(records,log['runs'],strict=True):
        check(rid==r['run_id'] and all(r['source_status'][s]=='available' for s in SOURCES),'trace id')
        events = stream(r)
        start = 0
        scope = ('check',rid)
        for t,(lag,call) in zip(DENSE,obs,strict=True):
            stop = bisect_left(events,(t,),lo=start)
            phases = head.score(*state.cut(scope,t,events[start:stop],SOURCES)).possible
            check(call==(phases[0] if len(phases)==1 else 6) and type(lag) is int and lag>0,'answer')
            start = stop
            count += 1
        state.close(scope)
    print(name,count,sha(trace),flush=True)


if __name__=='__main__':
    data = runs(Path(sys.argv[1]),'r06')
    with threadpool_limits(limits=1):
        for name in sys.argv[2:] or MODELS:
            verify(data,name)
