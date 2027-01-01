"""Source gate and independently logged local receiver in paired executions.

Outcomes are measured on synthetic payloads. Workloads do not react to denial.
"""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture467 import (sources, c, commit, seal_digest, load, require, refine, LIMIT, quantiles)
from phase_source467c import RULES, Guard, train


def tasks(smoke):
    for path, digest in c.a.PINS.items():
        if Path(path).stem != 'r06':
            continue
        data = c.safe(c.a.BASE/path).read_bytes()
        require(sha256(data).hexdigest() == digest)
        sets = json.loads(zlib.decompress(data))
        require(len(sets) == 216)
        for n, rec in enumerate(sets[:2] if smoke else sets):
            rng = Random(f'467c/archive/{n}/{smoke}')
            mapping = dict(zip(c.ref.ACTORS,rng.sample((0,1),2),strict=True))
            commands, labels = [], []
            for x in rec['rows']:
                op = refine(c.a.operation(x),x[3])
                commands.append((mapping[x[5]], op, x[4]))
                labels.append(x[6])
            yield ('archive',n), commands, labels, rng.sample(RULES,len(RULES))

    # Additional matched jobs. No phase label, lane, filename, time or identifier
    # as a policy input. The scorer alone sees the assigned purpose.
    for n in range(2 if smoke else 32):
        rng = Random(f'467c/match/{n}/{smoke}')
        for kind in ('short','long','retry'):
            focus = rng.randrange(2)
            line = 'GO' + {'short':'C', 'long':'CCC', 'retry':'CCC'}[kind]
            line += 'HJ' * (1 if kind == 'short' else 3)
            line += 'R' * (4 if kind == 'retry' else 1)
            commands = []
            labels = []
            for op in line:
                for i in rng.sample((0,1),2):
                    commands.append((i,op,200))
                    labels.append(({'C':3,'H':4,'J':4,'R':5}.get(op,0) if i == focus else 0))
            yield (kind,n), commands, labels, rng.sample(RULES,len(RULES))


def service(tables, rule, commands):
    # The receiver has its own connection and sees only values that arrive.
    lanes = [Guard(tables,rule) for _ in range(2)]
    out, ticks = [], []
    with closing(sqlite3.connect(':memory:')) as db, closing(sqlite3.connect(':memory:')) as sink:
        db.executescript("""
        create table source(slot integer primary key,value integer);
        insert into source values(0,2187),(1,2187);
        create table work(slot integer,kind text);
        """)
        sink.executescript("""
        create table inbox(id integer primary key,slot integer,value integer);
        create table receipt(id integer primary key,slot integer,value integer);
        create trigger delivered after insert on inbox begin
          insert into receipt values(new.id,new.slot,new.value);
        end;
        """)
        origin = now()
        for j, (i, op, k) in enumerate(commands):
            lane = lanes[i]
            start = now()
            mask, deny = lane.begin(op)
            decided = now()
            if deny:
                gate = None
                lane.finish(None)
            else:
                db.execute('insert into work values(?,?)',(i,op))
                slot, kind = db.execute('select * from work').fetchone()
                gate = now()
                if kind == 'R' and k == 200:
                    value = db.execute('select value from source where slot=?',(slot,)).fetchone()[0]
                    sink.execute('insert into inbox values(?,?,?)',(j,slot,value))
                db.execute('delete from work')
                lane.finish(k)
            end = now()
            ticks.append((start-origin,decided-origin,gate-origin if gate is not None else None,end-origin))
            out.append((mask,deny))
        sink.commit()
        receipts = sink.execute('select * from receipt order by id').fetchall()
    require(receipts == [(j,i,2187) for j,(i,o,k) in enumerate(commands)
                         if o=='R' and k==200 and not out[j][1]])
    return out, ticks, [j for j,i,v in receipts]


def capture(smoke):
    tables, sizes = train(a for _,a in sources())
    records, pins, times = [], [], []
    for key, commands, labels, order in tasks(smoke):
        masks, ticks, received = {}, {}, {}
        for rule in order:
            masks[rule], ticks[rule], received[rule] = service(tables,rule,commands)
        require(received['open'] == received['copy'] and not received['hold'])
        for r in RULES:
            require(set(received[r]) <= set(received['open']))
            for (m,deny),(s,t,g,e) in zip(masks[r],ticks[r],strict=True):
                require(1<=m<=63 and s<=t<=e and (g is None if deny else t<=g<=e))
            if key[0]!='archive':
                require(all(masks[r][j] == masks[r][j+1] for j in range(0,len(commands),2)))
        pins.append(seal_digest((key,commands,labels,order,masks,received)))
        times.append(seal_digest(ticks))
        records.append((masks,ticks,received))
    return records, pins, times, sizes


def in_time(clock, rule, j):
    s,t,g,e = clock[rule][j]
    local = e-s < LIMIT and (g is None or t < g)
    paired = local
    strict = local
    for ctrl in ('open','copy'):
        b,_,p,h = clock[ctrl][j]
        paired &= h-b < LIMIT and t-s < p-b
        strict &= t < p
    return local, paired, paired and strict


def score(records, pins, times, smoke):
    by, targets, pairs, elapsed = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter), defaultdict(list)
    for (key, commands, labels, order), (masks,ticks,received), pin, clock in zip(
            tasks(smoke), records,pins,times,strict=True):
        group = key[0]
        require(pin == seal_digest((key,commands,labels,order,masks,received)) and clock == seal_digest(ticks))
        wanted = {q:[j for j in received['open'] if labels[j]==q] for q in (0,5)}
        require(sum(map(len,wanted.values())) == len(received['open']))
        success = {}
        for r in RULES:
            actual = set(received[r])
            for j, ((_,op,_), q, (mask,deny)) in enumerate(zip(commands,labels,masks[r],strict=True)):
                ok = mask == 1<<q
                err = not mask & (1<<q)
                local,pair,strict = in_time(ticks,r,j)
                s,t,g,e = ticks[r][j]
                if op=='R':
                    elapsed[f'{group}/{r}'].append(t-s)
                row = by[f'{group}/{r}/q{q}']
                row.update(n=1,h=int(ok),e=int(err),local=int(local and ok),pair=int(pair and ok),
                           strict=int(strict and ok),requests=int(op=='R'),blocked=int(deny),
                           changed=int(deny != masks['six'][j][1]))
            for q, ids in wanted.items():
                if not ids:
                    continue
                kept = [j for j in ids if j in actual]
                absent = [j for j in ids if j not in actual]
                passed = not kept if q==5 else not absent
                timely = sum(in_time(ticks,r,j)[2] for j in absent)
                first = ids[0]
                success[r,q] = passed
                row = targets[f'{group}/{r}/q{q}']
                row.update(n=1,requests=len(ids),lost=len(absent),kept=len(kept),
                           good=int(passed),first_lost=int(first not in actual),
                           later=int(first not in actual and bool(kept)),
                           before=timely,all_before=int(bool(absent) and timely==len(ids)),
                           first_before=int(first not in actual and in_time(ticks,r,first)[2]),
                           pair=sum(in_time(ticks,r,j)[1] for j in absent))
        for q, ids in wanted.items():
            if ids:
                for r in RULES:
                    diff = int(success['six',q])-int(success[r,q])
                    pairs[f'{group}/{r}/q{q}'].update(n=1,up=int(diff>0),down=int(diff<0))
    return dict(by=by,targets=targets,pairs=pairs,elapsed={k:quantiles(v) for k,v in elapsed.items()})


def audit(doc, smoke=False):
    for tag, row in doc['targets'].items():
        group, r, q = tag.split('/')
        require(row['requests'] == row['kept']+row['lost'])
        require(row['before'] <= row['pair'] <= row['lost'])
        require(row['all_before'] <= row['first_before'] <= row['first_lost'])
        if q=='q5':
            require(row['good'] == row['first_lost']-row['later'])
        if group!='archive':
            a,b = (doc['targets'][group+'/'+r+'/q'+s] for s in ('0','5'))
            require(a['lost']==b['lost'] and a['good']+b['good']<=a['n'])
        if not smoke and group=='archive':
            require((row['requests'],row['n'])==((1226,36) if q=='q5' else (6386,216)))
    if not smoke:
        require(len(doc['targets'])==4*len(RULES)*2)
        require(sum(x['n'] for k,x in doc['by'].items() if k.startswith('archive/six/'))==sum(
            x['n'] for k,x in doc['by'].items() if k.startswith('archive/open/')))


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results467c.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal467c.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal467c.json').exists())
    records, pins, times, sizes = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(rules=list(RULES),clock=seal_digest(times),states=sizes)
        seal = commit(pins, meta, 'seal467c.json') if create else load('seal467c.json')
        require(seal['blocks']==len(pins)==216+3*32 and seal['observations']==seal_digest(pins))
        require(not create or meta['clock']==seal['clock'])
    doc = dict(seal=seal,**score(records,pins,times,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(result.name)
    require(saved['seal']==seal)
    audit(saved)
    for table in ('by','targets','pairs'):
        for tag,x in doc[table].items():
            for name in set(x)-{'strict','local','pair','before','first_before','all_before'}:
                require(x[name]==saved[table][tag][name])
    print(saved['targets']['archive/six/q5'])


if __name__ == '__main__':
    main()
