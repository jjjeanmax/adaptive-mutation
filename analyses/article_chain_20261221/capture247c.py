"""Companion control. Use readiness of the PREVIOUS numerical job, or omit it."""
from pathlib import Path
import json
import sys
import capture247 as c
from capture247 import HERE,check,verify_or_write,Call,Result,AttemptHistory,OPEN

OUT = HERE/'forecasts247c.json'


def compare(events,ready,variants,observe):
    histories = [AttemptHistory(v) for v in variants]
    alias = 'first'
    out = []
    for at,((verb,site,kind,code),observed) in enumerate(zip(events,ready,strict=True),1):
        call = Call(str(at),alias,verb,site,kind)
        out.append(tuple(hist.estimate(at,[call],None)[0][0] for hist in histories))
        # Application status 409 is distinct from 401. Never recode as a failed
        # credential check. Unsupported combinations clear the optional witness.
        check((kind==OPEN and observed is (code==200)) or
              (kind!=OPEN and observed is None))
        if kind==OPEN and code==200:
            alias = 'v'+str(at)
        result = Result(call.token,alias,code,False)
        for hist in histories:
            hist.close(at,[(call,result,observed if observe else None)])
    return out


def capture():
    pins = c.pins()
    variants,_,_ = c.fitted()
    corpus = json.loads((HERE/'ordinary247c.json').read_bytes())['runs']
    records = {}
    for i,r in enumerate(corpus):
        events = [row[:4] for row in r['events']]
        for source in (False,True):
            rows = compare(events,r['readiness'],variants,source)
            records[f'{i}/{int(source)}'] = c.encode(rows)
    check(len(records)==300)
    return dict(pins=pins,script=c.digest(Path(__file__)),records=records,corporate=None,delivery=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(OUT,capture(),len(sys.argv)==2))
