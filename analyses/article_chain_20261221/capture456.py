"""Compare queued preparation with direct lookup on receipt. Reuse 455D timing."""
import sys
import json
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))

from capture455d import (prior, require, commit, seal_digest, load, inputs, steps, c,
                         NAMES, WIDTH, PAGE, CHECK, zlib, timing, score, check,
                         Workers as Previous, execute as queued, take, Slot)
from capture455 import fit, examples
from phase_local_reader456 import ReadContext, LocalTable

ARMS = ('local','prepared','local_bad','prepared_bad')


class Workers(Previous):
    def __init__(self, issue, table):
        self.table = table
        super().__init__(issue)

    def worker(self, queue):
        for msg in iter(queue.get, None):
            try:
                if len(msg) == 2:
                    owner,cells = msg
                    rank = 0
                    continue
                arrival = now()
                cell,op,request = msg
                if cell is None:
                    mask = None
                elif type(cell) is ReadContext:
                    mask = cell.claim(self.table,owner,rank,op)
                    require(mask is not None)
                else:
                    mask = take(cell,owner,rank,op)
                confirmed = now()
                read = now()
                actual,code = cells[rank]
                check_sum = zlib.crc32(PAGE)
                end = now()
                require(op==actual and check_sum==CHECK)
                if type(cell) is Slot:
                    require(cell.owner is owner and rank==cell.rank)
                rank += 1
                self.receipts.put((request,code,mask,arrival,confirmed,read,end))
            except Exception as exc:
                self.receipts.put(exc)


def execute(pool, issue, lines, arm, seed, flip, ordering):
    if arm.startswith('prepared'):
        return queued(pool,issue,lines,arm,seed,flip,ordering)
    enabled = arm != 'control'
    owners = object(),object()
    histories = [(),()]
    limit = min(map(len,lines))
    changed = {}
    pending = []
    last = -WIDTH-2
    start = now()
    if pool:
        for j,cells in enumerate(lines):
            pool.lines[j ^ flip].put((owners[j],cells))
    for i,order,victim in steps(lines,seed):
        sent,receipts = {},{}
        for j in order:
            op = lines[j][i][0]
            posted = now()
            ctx = ReadContext(owners[j],i,histories[j],op) if enabled else None
            token = object()
            sent[j] = token,posted,op
            if pool:
                pool.lines[j ^ flip].put((ctx,op,token))
            else:
                answers = issue(histories[j],op) if enabled else ()
                receipts[j] = lines[j][i][1],answers,0,0,0,0
        if pool:
            for _ in order:
                reply = pool.receipts.get(timeout=10)
                if isinstance(reply,Exception):
                    raise reply
                j = next(j for j in order if sent[j][0] is reply[0])
                require(j not in receipts)
                receipts[j] = reply[1:]
        restart = now()
        if (len(order)==2 and i>last+WIDTH+1 and i+WIDTH+1<limit
                and receipts[0][0]==receipts[1][0] and sent[0][2]!=sent[1][2]):
            changed[i] = victim
            last = i
        for j in order:
            _,posted,op = sent[j]
            code,mask,*times = receipts[j]
            require((op,code)==lines[j][i])
            kind = (sent[1-j][2] if arm.endswith('_bad') and changed.get(i)==j else op)
            histories[j] = histories[j][1-WIDTH:]+((kind,code),)
            pending.append((i,j,mask,start,posted,times))
        start = restart
    results = {}
    for i,j,mask,start,posted,times in pending:
        tm = ()
        if pool:
            arrival,at,read,end = times
            require(start<=posted<=arrival<=at<=read<=end)
            require(enabled==(mask is not None))
            tm = (0,int(enabled),posted-start,at-start,arrival-start,at-start,read-start,end-start)
        results[i,j] = mask if enabled else (),tm
    return results,changed


def block(lines, rng, schedule, pool, issue):
    seed = rng.randrange(2**32)
    order = [*prior.ARMS,'control']
    rng.shuffle(order)
    plans = dict(zip(prior.ARMS, ARMS, strict=True))
    plans['control'] = 'control'
    flips, results, planned = [], {}, None
    ordering = {(i,j):schedule.randrange(2) for j in range(2) for i in range(len(lines[j]))}
    for name in order:
        flip = rng.randrange(2)
        flips.append(flip)
        arm = plans[name]
        results[arm], changed = execute(pool, issue, lines, arm, seed, flip, ordering)
        require(planned is None or planned == changed)
        planned = changed
    lag = {(i+d,j):d for i,j in changed.items() for d in range(1,WIDTH+2)}
    outputs, clocks = [], []
    for pos in sorted(results['control']):
        good, bad = results['local'][pos][0], results['local_bad'][pos][0]
        require(good == results['prepared'][pos][0] and bad == results['prepared_bad'][pos][0])
        d = lag.get(pos, 0)
        require(1 <= d <= WIDTH or good == bad)
        outputs.append((*pos,d,good,bad))
        clocks.append([results[arm][pos][1] for arm in ('control',*ARMS)])
    require(len(outputs) == sum(map(len,lines)))
    return outputs, clocks, (seed,order,flips,sorted(changed.items()))


def capture(live, smoke):
    rng, schedule = Random(455021), Random(455041)
    if smoke:
        model = prior.Dummy()
        sessions = [('smoke', k, [[('G',200)]*18, [('D',200)]*20]) for k in range(4)]
    else:
        model = fit()
        sessions = [(src,key,[[(c.a.operation(r),r[4]) for r in line] for line in raw])
                    for src,key,raw in inputs()]
    rng.shuffle(sessions)
    records, pins, times = [], [], []
    start = now()
    table = LocalTable(model.issue,[()] if smoke else (h for h,op,q in examples()))
    prep = now()-start
    pool = Workers(model.issue,table) if live else None
    try:
        for src,key,lines in sessions:
            out, clock, plan = block(lines, rng, schedule, pool, model.issue)
            pins.append(seal_digest([src,key,lines,plan,out]))
            times.append(seal_digest(clock))
            records.append((src,key,out,clock))
    finally:
        if pool:
            pool.close()
    n = sum(len(r[2]) for r in records)
    if not smoke:
        require(n == 29190 and len(pins) == 48 and
                seal_digest(pins) == load('seal455b.json')['observations'])
    return records, pins, dict(calls=n, methods=list(NAMES), arms=list(ARMS),
                                histories=len(table.rows)), seal_digest(times),prep


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    action = sys.argv[1]
    path = HERE/'results456.json'
    create = action == '--collect'
    if create:
        require(not path.exists() and not (HERE/'seal456.json').exists())
    records, pins, info, clock, prep = capture(action != '--verify', action == '--smoke')
    if action == '--smoke':
        old = Slot(object(),1,(0,{'G':(1,)}))
        require(take(old,object(),1,'G') is take(old,old.owner,2,'G')
                is take(old,old.owner,1,'D') is None)
        require(take(old,old.owner,1,'G') == (1,))
        require(capture(False,True)[1] == pins == prior.capture(False, True)[1])
        print(info, timing(records,ARMS)['prepared']['read_ns'])
        return
    summary = timing(records,ARMS) if create else load(path.name)['timing']
    meta = dict(**info, timing=seal_digest(summary))
    seal = (commit(pins,dict(**meta,clock=clock,build_ns=prep),'seal456.json') if create
            else load('seal456.json'))
    require(seal['blocks'] == len(records) and seal['observations'] == seal_digest(pins)
            and all(seal[k] == v for k,v in meta.items()))
    if create:
        require(seal['clock'] == clock and seal['build_ns']==prep)
    metrics = score(records,ARMS,NAMES,inputs)
    if create:
        check(metrics, metrics, ARMS,NAMES)
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(seal=seal,metrics=metrics,timing=summary),f,sort_keys=True,
                      separators=(',',':'))
            f.write('\n')
    old = load(path.name)
    require(old['seal'] == seal)
    check(metrics,old['metrics'],ARMS,NAMES)
    for arm in ARMS:
        t = old['metrics'][arm]['all']
        if arm.startswith('local'):
            require(t['seen']==t['n'] and t['before']==t['prearrival']==0)
            for name in NAMES:
                require(t[name]['confirmed']==t[name]['h'] and t[name]['excluded']==t[name]['e'])
        print(arm,t['before'],t['seen'],t['either'])


if __name__ == '__main__':
    main()
