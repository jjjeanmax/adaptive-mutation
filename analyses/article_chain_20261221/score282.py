"""Replay the frozen local series, adjudicating actual use only after inference."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture282 as c
from capture282 import a, check, f, HERE, Call, Result, DispatchEvidence, QueueEvent
from phase_request_arrival import Seen
from phase_request_outcome_history import Note
from phase_request_source_alternatives import SourceAlternatives
from phase_request_two_lines import GAP

DEST = HERE/'scores282.json'
RAW = '786ca5ed7f2c260df9388850ecb6d6dd9c18ae3dd7455e8604d74ee252477537'
USES = '1a268dfcecb3d17ceb0d61a69acb0519ae3d5f140f319ad20582e2feff6a63c0'
ARMS = ('original','absent','cause','worker','both','other','duplicate','expired',
        'wrong_event','client','client_cause')


def event(fields):
    return QueueEvent(Call(*fields[0]),*fields[1:])


def replay(row,setup,arm):
    original = arm=='original'
    model = (SourceAlternatives if original else DispatchEvidence)(*setup)
    for at,request,forecast,batch,result,bit,end in row['prefix']:
        q,r = Call(*request),Result(*result)
        output = model.estimate(at,q)
        if arm=='both':
            check(list(output)==forecast)
        events = tuple(map(event,batch))
        if arm=='wrong_event':
            events = tuple(e._replace(event='queued' if e.event=='full' else 'full')
                           for e in events)
        if arm in ('absent','client','worker'):
            events = ()
        kwargs = {} if original else dict(admissions=events,closed=end)
        model.close(r,bit,access_source=True,**kwargs)
        check(not model.broken)
    check(bit is True and r.status==200 and q.before!=r.after)
    claim = event(row['claim'])
    claims = (claim,)
    if arm in ('absent','client','client_cause','cause'):
        claims = ()
    elif arm=='other':
        claims = (claim._replace(opening='other'),)
    elif arm=='duplicate':
        claims = (claim,claim)
    elif arm=='expired':
        claims = (claim._replace(issued=row['at']-GAP-1),)
    receipts = notes = ()
    if arm in ('client','client_cause'):
        # Counterfactual projection, never used for observed delivery.
        receipts = (Seen(q.token,r.after,end),)
        notes = (Note(q.token,q.before,r.after,end,end,True),)
    output = model.estimate(row['at'],claim.call,receipts,notes=notes,
                            **({} if original else {'claims':claims}))
    check(not model.broken)
    if arm=='both':
        check(list(output)==row['forecast'] and [s.used for s in model._states]==row['used'])
    return output.possible


def adjudicate(row,detail):
    block,n,cause,count,(before,after,done) = detail
    total = n*(n+1)//2
    check(before==[0,None] and after in ([total,None],[0,total]))
    role = 'balance' if after[0]==total else 'inventory'
    check(len(row['prefix'])==count+1)
    last = -1
    for i,(at,q,p,events,result,bit,closed) in enumerate(row['prefix']):
        check(last < at < closed and q==[f'open{i}','pending','POST',0,c.OPEN])
        if i<count:
            check(len(events)==1 and result==[q[0],q[1],401,False] and bit is False)
            item = event(events[0])
            check(item.call==Call(*q) and at < item.issued <= item.received < closed)
            check(item.event=={'busy':'queued','capacity':'full'}[cause])
        else:
            check(not events and result==[q[0],'current',200,False] and bit is True)
        last = closed
    e = event(row['claim'])
    check(e.call==Call('read','current','GET',0,c.CATALOG) and e.event=='claimed'
          and e.opening==q[0] and last < row['posted'] <= e.issued <= e.received
          <= row['at'] <= row['delivered'] < done)
    check(e.issued <= row['begin'] < row['end'] < done and min(row['controls'])>0)
    return block,n,cause,count,role


def score():
    check(a.c.digest(c.DEST)==RAW and a.c.digest(c.USES)==USES)
    data = json.loads(c.DEST.read_bytes())
    check(data['pins']==c.pins())
    setup = f.model()
    observations = data['rows']
    forecasts = [{arm:replay(r,setup,arm) for arm in ARMS} for r in observations]
    ledger = json.loads(c.USES.read_bytes())
    check(ledger['observations']==RAW and len(observations)==256)
    pairs,groups,times = defaultdict(dict),defaultdict(Counter),defaultdict(Counter)
    for row,pred,detail in zip(observations,forecasts,ledger['ledger'],strict=True):
        block,n,cause,count,role = adjudicate(row,detail)
        group = pairs[block,n,cause,count]
        check(role not in group)
        group[role] = pred
        check(pred['original']==pred['absent'])
        check(all(pred[k]==pred['cause'] for k in ('other','duplicate','expired')))
        for arm,mask in pred.items():
            ctr = groups[f'{cause}/{role}/{arm}']
            ctr['read'] += 1
            ctr['q0'] += mask==1
            ctr['excluded_q0'] += not mask&1
            ctr['ambiguous'] += mask.bit_count()>1
            ctr[f'mask_{mask}'] += 1
        elapsed = row['delivered']-row['claim'][3]
        live = elapsed <= GAP and row['delivered'] < row['end']
        timely = live and elapsed < min(row['controls'])
        for key in ('all',str(n),role,cause,f'{cause}/{role}',f'{cause}/{role}/{n}'):
            ctr = times[key]
            ctr['read'] += 1
            ctr['used'] += all(row['used'])
            ctr['within_250ms'] += elapsed<=GAP
            ctr['before_end'] += live
            ctr['strict'] += timely
            ctr['strict_q0'] += timely and pred['both']==1
            ctr['max_ns'] = max(ctr['max_ns'],elapsed)
            ctr['min_ns'] = min(ctr.get('min_ns',elapsed),elapsed)
    check(set(pairs)=={p[:4] for p in c.schedule()})
    equal = {k:sum(g['balance'][k]==g['inventory'][k] for g in pairs.values()) for k in ARMS}
    return dict(pins={c.DEST.name:RAW,c.USES.name:USES,'scorer':a.c.digest(Path(__file__))},
                equal_pairs=equal, pairs=len(pairs),results=dict(groups),time=dict(times),
                corporate=None,autonomous=None,first_read_only=True)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(c.verify_or_write(DEST,score(),len(sys.argv)==2))
