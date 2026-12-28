"""Two authorized numeric tasks. Logical order only. No network or private input."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys

import capture258 as c
import ordinary247b as jobs
import prefix238 as p
from capture258 import ARMS, HERE, a, check, verify_or_write

DEST = HERE/'control258.json'
LENGTHS = (1,4,8,16,32,48,64)
CASES = ('clean','lost_open','lost_first','lost_second','no_second_open')
BASE = 'ff365ddc2c63151d7b7a9e78dbe1393db518c075ad6ecd4ff39984afba0fc54b'


def job(count,n,channel):
    rows = [jobs.Assignment(1,j,j+1,0,jobs.OPEN,-1) for j in range(count)]
    rows.extend(jobs.Assignment(1,j+count,count,0,jobs.CATALOG,channel) for j in range(n))
    return rows


def replay(model,count,n,first,same,case):
    # Two authorized actors. Separate service cursors over identical immutable values.
    order = first,1-first
    tasks = [job(count,n,0 if same else line) for line in (0,1)]
    services = [jobs.Service(1) for _ in order]
    totals = [jobs.Receiver() for _ in order]
    base = p.Observer(model)
    extra = c.Bound()
    previous = ['left','right']
    receipts = []
    tick = 0
    for j in range(count+n):
        for lane in order:
            action = tasks[lane][j]
            opening = j<count
            hide = ((case=='lost_open' and j==count-1) or
                    (case=='lost_first' and j==count and lane==first) or
                    (case=='lost_second' and j==count and lane!=first))
            absent = case=='no_second_open' and opening and lane!=first
            tick += 4_000_000
            token = str(tick)
            if not absent:
                verb = 'POST' if opening else 'GET'
                kind = 0 if hide else action.operation
                item = None if opening or hide else action.channel
                req = p.Call(token,previous[lane],verb,0,kind)
                obs = c.Call(verb,0,kind,item)
                estimate = base.issue(tick,(req,),tuple(receipts),None,None)
                masks,lanes = estimate[0]
                known = lane if lanes[0]>=0 else None
                flags = extra.observe(known,tick,obs)
                original = masks[0][0]
                if not opening:
                    yield int(lane!=first),j-count,original,flags,c.proposal(original,flags)
            # Service execution and the arithmetic check are after the decision.
            answer = services[lane].execute(action)
            totals[lane].accept(answer)
            if not absent:
                status = None if hide else answer.status
                after = 'id'+token if opening else previous[lane]
                result = p.Result(token,after,status,False)
                bits = {(token,previous[lane],after,'local'):True} if opening else {}
                base.close(tick,(req,),(result,),('local',),bits)
                receipts = [p.Seen(token,after,tick+1)]
                extra.returned(lane,tick+1,obs,status,opening)
                previous[lane] = after
    for lane,received in enumerate(totals):
        channel = 0 if same else lane
        expected = 12*(1000+20*channel)+66
        check(received.count==12*n and received.total==n*expected)
        check(all(sum(rec.values)==expected for rec in received.rows))


def control():
    check(a.c.digest(c.DEST)==BASE)
    check(json.loads(c.DEST.read_bytes())['pins']==c.pins())
    model = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    tables = defaultdict(Counter)
    examples = {}
    total = 0
    for count,n,same,case in product(LENGTHS,LENGTHS,(True,False),CASES):
        for first in (0,1):
            rows = list(replay(model,count,n,first,same,case))
            if first==0:
                reference = rows
            check(len(rows)==2*n and rows==reference)
            total += 1
            for second,j,old,bits,masks in rows:
                for arm,mask in zip(ARMS,masks,strict=True):
                    key = f'{"same" if same else "different"}/{case}/{arm}'
                    for tag in [key,key+('/second' if second else '/first')]:
                        tables[tag].update(n=1,exact=int(bool(bits&c.EXACT)),
                            correct=int(mask==1),false_q3=int(mask==8),
                            excluded=int(not mask&1),lost=int(old==1 and mask!=1),
                            new_errors=int(old&1 and not mask&1),changed=int(old!=mask),
                            initial_25=int(old==25),from_25_to_8=int(old==25 and mask==8))
                    if old==25 and mask==8:
                        examples.setdefault(key,dict(opens=count,reads=n,second=second,
                                                      position=j+1,flags=bits))
    check(total==980)
    return dict(cases=total,results=tables,examples=examples,
                pins={f.name:a.c.digest(f) for f in (HERE/'PLAN258B.md',Path(__file__),
                    Path(jobs.__file__),p.f.MODEL,p.DEST,c.DEST)},
                delivery=None,corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(DEST,control(),bool(sys.argv[1:])))
