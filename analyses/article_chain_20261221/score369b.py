"""Only after a seal examine the reference and the matching control."""
from bisect import bisect_right
from collections import Counter, defaultdict
from typing import NamedTuple

from calibration369 import require,a
from phase_request_exclusions import Prefix
from check367 import percentiles

ARMS = ('base','replicated','fresh','no_status')
BOUND = 250_000_000


class Call(NamedTuple):
    sent: int
    placed: int
    arrival: int
    ready: int
    process: int
    returned: int
    route: tuple
    status: int
    estimates: tuple
    idx: int


def check(row, parameters):
    source,table = parameters or (None,None)
    linked = set()
    service = defaultdict(list)
    for stamp,route,status in row['service']:
        service[route,status].append(stamp)
    timeline = [t for t,q,reason in row['truth']]
    require(timeline==sorted(set(timeline)))
    require(len(row['jobs'][0])==1)
    # With level zero there can be an instrumentation-only empty root.
    require(len(row['jobs'][1])==row['episodes'])
    histories = []
    observed = 0
    for side,jobs in enumerate(row['jobs']):
        codes = [(t,status) for t,who,status in row['clients'] if who==('legit','agent')[side]]
        line = []
        prefix = Prefix()
        model = source.stream() if parameters else None
        for job in jobs:
            histories_for_job = [(source.stream(),Prefix()) for _ in range(2)] if model else []
            for rank, (ticket,route,start,placed,received,status,forecasts) in enumerate(job['calls']):
                require(ticket not in linked and job['opened']<=start<=received<=job['closed'])
                linked.add(ticket)
                seen,arrival,delivery,process = row['checked'][ticket]
                require(seen==route and delivery is not None)
                record,ready = delivery
                require(record==forecasts and len(record)==(4 if parameters else 0))
                require(start<=placed<=arrival<=ready<=process<=received)
                require(not line or line[-1].returned<=start)
                # Same route+code may be concurrent. Check a bijection separately.
                j = len(line)
                t,code = codes[j]
                require(t>=received and code==status)
                if j:
                    require(codes[j-1][0]<=start)
                if model:
                    dest,method,path = route
                    op = a.operation((dest,method,None,path))
                    raw = model.issue(j,method,op)
                    key = prefix.observe(j,method,op,raw)
                    require((raw,table.compare(key)[-1])==record[:2])
                    for ix,(s,p) in enumerate(histories_for_job):
                        original = s.issue(rank,method,op)
                        observation = p.observe(rank,method,op,original)
                        require(record[ix+2] == table.compare(observation)[-1])
                        code_seen = None if ix and (j+13)%32<4 else status
                        p.returned(rank,method,op,original,code_seen)
                        s.finish(code_seen)
                    prefix.returned(j,method,op,raw,status)
                    model.finish(status)
                idx = bisect_right(timeline,start)-1
                require(idx>=0)
                line.append(Call(start,placed,arrival,ready,process,received,route,status,record,idx))
        require(len(line)==len(codes))
        histories.append(line)
        observed+=len(line)
    require(observed==len(row['clients'])==len(row['service'])==len(row['checked']))
    # Sort intervals by end time and match earliest unused eligible timestamp.
    for event in sorted(sum(histories,[]),key=lambda c:c.returned):
        stamps = service[event.route,event.status]
        first = next((i for i,t in enumerate(stamps) if event.process<=t<=event.returned),None)
        require(first is not None)
        stamps.pop(first)
    require(all(not seq for seq in service.values()))
    return histories


def inside(row,idx):
    return min(row['stop'],row['truth'][idx+1][0] if idx+1<len(row['truth']) else row['stop'])


def counters(event,col,q,limit,paired=False):
    if event is None:
        return dict(n=1,missing=1,exact=0,excluded=0,own=0,strict=0,possible=0,
                    possible_strict=0,timely_excluded=0,both_bounds=0,trigger=0,entry=0)
    pred = event.estimates[col]
    exact = int(pred==1<<q)
    excluded = int(not pred & (1<<q))
    local = event.ready<min(limit,event.process)
    strong = local and paired
    return dict(n=1,missing=0,exact=exact,excluded=excluded,own=int(local)*exact,
                strict=int(strong)*exact,possible=int(local),possible_strict=int(strong),
                timely_excluded=int(local)*excluded,both_bounds=int(paired),
                trigger=int(event.sent<limit),entry=int(event.arrival<min(limit,event.process)))


def paired_deadline(event, control, t0, c0):
    return (event.ready-t0<control.process-c0 and
            event.ready-event.sent<control.process-control.sent)


def score(records,source,table):
    totals = Counter()
    groups = defaultdict(Counter)
    clocks = defaultdict(list)
    blocks = []
    for b,level,pair in records:
        observed,control = pair['1'], pair['0']
        actual = check(observed,(source,table))
        reference = check(control,None)
        mode = ('fast','slow')[b]
        totals.update(blocks=1)
        local = defaultdict(Counter)
        audit = Counter()
        for side in range(2):
            prefix_ok = True
            first = {}
            matches = []
            ctrl = [c for c in reference[side] if c.sent<control['stop']]
            calls = [c for c in actual[side] if c.sent<observed['stop']]
            audit.update(control=len(ctrl),outside_observed=len(actual[side])-len(calls),
                         outside_control=len(reference[side])-len(ctrl),calls=len(calls))
            common = 0
            for i,event in enumerate(calls):
                idx = event.idx
                q = observed['truth'][idx][1] if side else 0
                kind = 'routine' if not side else 'preparation' if not q else 'incident'
                first.setdefault(idx,i)
                limit = min(event.sent+BOUND,inside(observed,idx) if side else observed['stop'])
                prefix_ok = prefix_ok and i<len(ctrl) and event.route==ctrl[i].route
                common += int(prefix_ok)
                own = event.ready<min(event.process,limit)
                strict = prefix_ok and paired_deadline(event,ctrl[i],observed['origin'],control['origin'])
                matches.append(strict)
                if prefix_ok:
                    ref = ctrl[i]
                    audit.update(relative=int(event.ready-event.sent<ref.process-ref.sent),
                        absolute=int(event.ready-observed['origin']<ref.process-control['origin']))
                    clocks[mode+'/start_shift'].append((event.sent-observed['origin'])-
                                                     (ref.sent-control['origin']))
                    prefix_ok = event.status==ref.status
                for name,t in (('sender',event.placed-event.sent),('arrival',event.arrival-event.sent),
                    ('ready',event.ready-event.sent),('margin',event.process-event.ready),
                    ('return',event.returned-event.sent)):
                    clocks[mode+'/'+name].append(t)
                audit.update(before_process=int(event.ready<event.process),
                             equal=int(event.ready==event.process),live=int(own))
                for col,arm in enumerate(ARMS):
                    values = counters(event,col,q,limit,strict)
                    for tag in ('all',kind,'q'+str(q)):
                        local['/'.join((arm,'op',tag))].update(values)
            audit.update(common=common,unmatched=len(calls)-common,control_only=len(ctrl)-common)
            if not side:
                continue
            for idx,(start,q,reason) in enumerate(observed['truth']):
                if idx==0 or start>=observed['stop']:
                    continue
                end = inside(observed,idx)
                require(end>start and (q!=0 or reason=='agent_stopped'))
                limit = min(end,start+BOUND)
                i = first.get(idx)
                event = calls[i] if i is not None else None
                if event is not None:
                    require(start<=event.sent<end)
                    clocks[mode+'/first_q'+str(q)].append(event.ready-start)
                audit.update(transitions=1,censored=int(observed['stop']<start+BOUND and end==observed['stop']))
                for col,arm in enumerate(ARMS):
                    values = counters(event,col,q,limit,False if i is None else matches[i])
                    for tag in ('all','q'+str(q)):
                        local['/'.join((arm,'first',tag))].update(values)
        totals.update(audit)
        groups[mode+'/audit'].update(audit)
        for key,val in local.items():
            groups[mode+'/'+key].update(val)
        blocks.append(dict(mode=mode,level=level,audit=dict(audit),counts=dict(local)))
    return dict(totals=totals,groups=dict(groups),blocks=blocks,
                durations_ns={k:percentiles(v) for k,v in clocks.items()})
