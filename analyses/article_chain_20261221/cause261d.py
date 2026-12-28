"""An adapter sensitivity control. No server, no credential checks, no HTTP."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from routine261c import (a, check, fit, HERE, p, verify_or_write, CompletionModel,
                         TransitionHistory, Call, Seen, Result, CATALOG, OPEN)

DEST = HERE/'cause261d.json'
SOURCE = HERE/'ordinary247c.json'
MODES = {'reason': (409,None), 'missing': (None,None),
         'bit': (None,False), 'collapsed': (401,False)}
STEPS = (25,100,150,250,251)


def prefix(record):
    rows = []
    for (verb,site,kind,code,_),ready in zip(record['events'],record['readiness'],strict=True):
        if verb=='GET':
            # No outcome of the read is used.
            check(site==0 and kind==CATALOG and rows and rows[-1]==200)
            return tuple(rows)
        check((verb,site,kind)==('POST',0,OPEN) and code in (409,200)
              and ready is (code==200) and 200 not in rows)
        rows.append(code)
    raise ValueError('missing first read')


def replay(model,rules,history,step,hidden,mode):
    o = TransitionHistory(model,rules)
    key,receipt,proof = 'waiting',(),None
    gap = step*1_000_000
    for j,status in enumerate(history):
        at = (j+1)*gap
        call = Call('batch'+str(j),key,'POST',0,OPEN)
        o.compare(at,call,receipt,proof=proof)
        code,bit = (200,True) if status==200 else MODES[mode]
        after = 'registered' if status==200 else key
        proof = o.close(Result(call.token,after,code,False),bit)
        check(not o.broken)
        receipt = (Seen(call.token,after,at+1),)
        key = after
    q = Call('ledger',key,'GET',0,0 if hidden else CATALOG)
    result = o.compare((len(history)+1)*gap,q,receipt,proof=proof)
    check(not o.broken)
    return result


def run():
    model = CompletionModel(json.loads(p.f.MODEL.read_bytes()))
    rules = fit.table()
    records = json.loads(SOURCE.read_bytes())['runs']
    frequencies = Counter(map(prefix,records))
    groups = defaultdict(Counter)
    pairs = defaultdict(Counter)
    matrix = {}
    for history,n in sorted(frequencies.items()):
        waits = len(history)-1
        check(history==(409,)*waits+(200,))
        for step in STEPS:
            band = 'eligible' if waits>=3 and step<=250 else 'other'
            for hidden in (True,False):
                group = ('hidden' if hidden else 'seen')+'/'+band
                results = {m:replay(model,rules,history,step,hidden,m) for m in MODES}
                matrix[f'{waits}/{step}/{int(hidden)}'] = results
                for m,r in results.items():
                    for arm in ('original','conditioned'):
                        val = getattr(r,arm)
                        plain = getattr(results['reason'],arm)
                        row = groups[f'{group}/{m}/{arm}']
                        row.update(n=n,correct=n*(val==1),ambiguous_kept=n*int(val!=1 and val&1),
                                   excluded=n*int(not val&1),only_q3=n*(val==8),
                                   narrowed_excluded=n*int(not r.original&1 and val!=r.original))
                        pairs[f'{group}/{m}/{arm}'][f'{plain}->{val}'] += n
    return dict(cases=len(records),prefix_counts={len(h)-1:n for h,n in frequencies.items()},
                counts=groups,from_reason=pairs,masks=matrix,columns=['original','conditioned','forced'],
                pins={path.name:a.c.digest(path) for path in
                      (SOURCE,Path(__file__),HERE/'PLAN261D.md',HERE/'routine261c.py',
                       a.LAB/'phase_request_transition_contrast.py',p.f.MODEL,fit.DEST)},
                delivery=None,corporate=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,run(),len(sys.argv)==2))
