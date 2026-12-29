"""Check before-send forecast bytes separately from stage labels and job exits."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from live316 import check, frozen, pins, schedule, DEST, BOUND, NS

ARMS = [group+'/'+name for group in ('keep','fresh') for name in frozen.NAMES]
WAIT = 200_000_000


def quantile(data):
    v = sorted(data)
    if not v:
        return []
    return [v[(len(v)*p-1)//100] for p in (1,50,95,100)]


def verify(row,weights):
    origin,stop = row['origin'],row['stop']
    check(stop-origin == (10*NS if row['block']%2 else 4250000000))
    check(row['ref'][0][1] == 0 and len(row['background']) == 1)
    check(all(a < b and p != q for (a,p),(b,q) in zip(row['ref'],row['ref'][1:])))
    for lane,group in enumerate(('background','episodes')):
        control = frozen.Estimate(weights)
        log = [(t,s) for t,l,s in row['checks'] if l==lane]
        step = 0
        last = origin
        for seq,j in enumerate(row[group],1):
            t = j['start']
            check(last<t<=j['leaving']<=j['resume']<=j['registered'])
            check(j['version']==seq and j['retired']==6)
            reset = frozen.Estimate(weights)
            for i,c in enumerate(j['calls']):
                t0,s,v = c['enter'],c['status'],c['verb']
                accepted,status = log[step]
                check(t<t0<=c['ready']<c['send']<=accepted<=c['receipt']<=j['leaving'])
                check(status==s and v in (0,1))
                for model,h in zip((control,reset),c['answer'],strict=True):
                    reply = model.call(t0,v,True)
                    check(reply.hex()==h)
                    if not i and model is reset:
                        check(frozen.OUT.unpack(reply)[:8] == (6,)*8)
                    model.returned(c['receipt'],t0,s)
                step += 1
                t = c['receipt']
            last = j['registered']
        check(len(log)==step)


class Table:
    def __init__(self):
        self.by_call = defaultdict(Counter)
        self.onset = defaultdict(Counter)
        self.errors = defaultdict(Counter)
        self.lifecycle = Counter()
        self.lags = defaultdict(list)

    def check_decision(self, first, q, call, limit, *, lane=None):
        keys = [str(q)]
        if not first and not q:
            keys.append('background' if lane=='background' else 'between')
        if not call or call['ready']>=limit:
            outputs = [6]*len(ARMS)
        else:
            outputs = [code for h in call['answer'] for code in frozen.OUT.unpack(bytes.fromhex(h))[:8]]
        for name,code in zip(ARMS,outputs,strict=True):
            for key in keys:
                z = (self.onset if first else self.by_call)[name+'/'+key]
                z.update(n=1,ok=int(q==code),unknown=int(code==6),wrong=int(code not in (q,6)))
                if first:
                    z.update(absent=int(not call),outside=int(bool(call and call['ready']>=limit)))
            if code not in (q,6):
                self.errors[name+('/first/' if first else '/calls/')+str(q)][code] += 1

    def add(self,r):
        stop = r['stop']
        intervals = [(t,q) for t,q in r['ref'] if t<stop]
        stamps = [s for s,_ in intervals]
        nxt = stamps[1:]+[stop]
        events = defaultdict(list)
        finished = []
        timers = []
        count = self.lifecycle
        for lane in ('background','episodes'):
            data = [c for j in r[lane] for c in j['calls']]
            if lane=='episodes':
                finished = [j for j in r[lane] if j['registered']<stop]
                starts = [c['enter'] for c in data]
                timers = [c['receipt']+WAIT for c,b in zip(data,starts[1:]+[stop])
                          if c['receipt']+WAIT<min(b,stop)]
            for c in data:
                at = c['enter']
                if at>=stop:
                    count['censored_calls']+=1
                    continue
                self.lags['registered'].append(c['ready']-at)
                self.lags['to_dispatch'].append(c['send']-at)
                self.lags['to_return'].append(c['receipt']-c['send'])
                self.lags['lead'].append(c['send']-c['ready'])
                i = bisect_right(stamps,at)-1
                check(i>=0)
                if lane=='episodes':
                    q = intervals[i][1]
                    limit = nxt[i]
                    events[i].append(c)
                else:
                    q,limit = 0,stop
                self.check_decision(False,q,c,min(at+BOUND,limit),lane=lane)
        count['recordings'] += 1
        count['within_horizon'] += len(finished)
        count['outside_horizon'] += len(r['episodes'])-len(finished)
        count['timer_signals'] += len(timers)
        for i,(t,q) in enumerate(intervals):
            if not i:
                continue
            end = nxt[i]
            limit = min(t+BOUND,end)
            hits = [j for j in finished if t<j['registered']<end]
            alarms = [z for z in timers if t<z<end]
            c = events[i][0] if events[i] else None
            self.check_decision(True,q,c,limit if c and t<c['enter'] else -1)
            if q==0:
                count['stops']+=1
                count['no_call']+=int(not c)
                count['late_call']+=int(bool(c and c['enter']>=limit))
                count['stop_prior_ready']+=int(any(j['calls'] and j['start']<t<j['leaving'] and
                    j['registered']<limit for j in hits))
                # Exactly one signal after this stop and before the next phase.
                count['exit_timely'] += int(len(hits)==1 and bool(hits[0]['calls']) and hits[0]['start']<t<hits[0]['leaving']
                                            and hits[0]['registered']<limit)
                count['exit_duplicate'] += max(0,len(hits)-1)
                count['timer_timely'] += int(any(u<limit for u in alarms))
                count['call_timely'] += int(bool(c and t<c['enter']<limit))
                count['short'] += int(end-t<BOUND)
                if len(hits)==1:
                    self.lags['end'].append(hits[0]['registered']-t)
            else:
                count['active']+=1
                count['premature']+=int(bool(hits))
                count['premature_timer']+=int(bool(alarms))
                count['early_timers']+=len(alarms)
        count['unpaired']+=sum(bisect_right(stamps,j['registered'])<=1 for j in finished)

    def result(self):
        return dict(calls=self.by_call,first=self.onset,errors=self.errors,lifecycle=self.lifecycle,
                    timing={k:quantile(a) for k,a in self.lags.items()})


def run():
    doc=json.loads(DEST.read_bytes())
    check(doc['pins']==pins())
    weights=frozen.models()
    tables = defaultdict(Table)
    per_run=[]
    for i,(r,key) in enumerate(zip(doc['rows'],schedule(),strict=True)):
        check((r['block'],r['level'],r['seed'])==key)
        verify(r,weights)
        single=Table()
        for table in (tables['all'],tables['slow' if key[0]%2 else 'normal'],single):
            table.add(r)
        per_run.append(dict(index=i,lifecycle=single.lifecycle,
                            first={k:v for k,v in single.onset.items() if 'us_shift_context' in k}))
    result = {k:v.result() for k,v in tables.items()}
    for k in ('normal','slow','all'):
        print(k,result[k]['lifecycle'],result[k]['timing'],flush=True)
    result['runs']=per_run
    result['pins']={p.name:frozen.x.sha(p) for p in (DEST,HERE/'score316.py')}
    frozen.x.save(HERE/'scores316.json',result)


if __name__=='__main__':
    run()
