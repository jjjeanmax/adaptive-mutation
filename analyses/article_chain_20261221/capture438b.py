"""Passive prefix replay, only training verdicts enter fitting. No event files."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture413b import (c, commit, digest, seal_digest, require, MODES, learn,
                         fit, train, Kernel, ResponseBranches)
from capture434b import fit as short_memory
from phase_joint_history438 import (Completion, Recent, Training, JointEstimate,
                                    snapshot, ARMS)


def load(name):
    return json.loads((HERE/name).read_bytes())


def setup():
    graphs, _ = learn()
    source, table = fit()
    _, edges, _ = train()
    require(digest([sorted((repr(k), v) for k,v in t.items()) for t in table])
            == load('seal369.json')['tables'])
    require(digest([sorted(g) for g in graphs]) == load('seal413b.json')['summary']['graphs'])
    return Kernel(ResponseBranches(source,table),edges), graphs, Recent(short_memory())


def replay(row, model, flip=0, training=False):
    servers = [(e['received_s'], i, e) for i, e in c.calls(row).items()]
    clients = [(e['time_s'], None, e) for e in row['clients']
               if e['time_s'] < row['observation_end_s']]
    streams = ([Completion(model, timed=True) for _ in MODES] if training else
               [JointEstimate(*model) for _ in MODES])
    counts, result = [0,0], {}
    for stamp, index, event in sorted(servers+clients, key=lambda a:a[0]):
        t = int(stamp*1_000_000_000)
        channel = int(index is None)
        hide = counts[channel] % 32 < 4
        counts[channel] += 1
        if channel:
            # At the return only. Changing the anonymous names permutes outputs.
            lane = c.ref.ACTORS.index(event['actor']) ^ flip
            for k, s in enumerate(streams):
                s.returned(t, lane, None if k and hide else event['status'],
                           elapsed=int(event['latency_ms']*1_000_000))
            continue
        op = c.operation(event)
        args = t, event['method'], op
        result[index] = tuple(snapshot(s,*args) if training else s.issue_at(*args)
                              for s in streams)
        for k, s in enumerate(streams):
            s.observe(None if k and hide else event['status'],
                      occurred=int(event['occurred_s']*1_000_000_000),
                      elapsed=int(event['latency_ms']*1_000_000))
    return result


def train_rules(recent):
    learner = Training()
    totals = Counter()
    for name, _, row, rec in c.inputs(True):
        sample = ('r04','r05').index(name)
        out = replay(row, recent, training=True)
        events = c.ref.direct(row)
        links = c.ref.compatibility(events, row['clients'])
        rank = 0
        for i, views in out.items():
            who = links[i][0]
            if who not in c.ref.ACTORS:
                totals['unresolved'] += 1
                continue
            lane = c.ref.ACTORS.index(who)
            r = rec['rows'][rank]
            require(r[5] == who and events[i]['received_s'] == r[7])
            rank += 1
            for view in views:
                learner.add(sample, view, lane, r[6])
        require(rank == len(rec['rows']))
        totals[name] += rank
    rules = learner.freeze()
    require(totals == dict(r04=13502, r05=24434, unresolved=362))
    return rules, dict(used=totals, groups=[len(d) for d in learner.examples],
                       retained=len(rules), rules=digest(sorted(rules.items())))


def mirrored(out, reverse):
    require(out.keys() == reverse.keys())
    for i, pair in out.items():
        for (u,p), (v,q) in zip(pair,reverse[i],strict=True):
            require(u.op == v.op and u.masks == v.masks[::-1])
            require(u.states == tuple(sorted((b,a) for a,b in v.states)))
            require(p == tuple(item[::-1] for item in q))


def collect(smoke):
    kernel, graphs, recent = setup()
    rules, info = train_rules(recent)
    print('training',info,flush=True)
    model = kernel, graphs, recent, rules
    seen, pins, rows = set(), [], []
    for name, _, row, rec in c.inputs(False):
        out = replay(row, model)
        if name not in seen:
            mirrored(out, replay(row, model, flip=1))
            seen.add(name)
        pins.append(digest((name, rec['id'], out)))
        rows.append((name,row,rec,out))
        if smoke:
            break
        if len(pins)%60 == 0:
            print('records',len(pins),flush=True)
    n = sum(len(item[-1]) for item in rows)
    require(smoke or (len(pins) == 276 and n == 204786 and len(seen)==3))
    return pins, dict(training=info, count=n, modes=list(MODES), arms=list(ARMS),
                      swapped=sorted(seen)), rows


def main():
    arg, = sys.argv[1:]
    require(arg in ('--smoke', '--collect', '--verify'))
    smoke = arg=='--smoke'
    pins, info, rows = collect(smoke)
    if smoke:
        print(info['count'], 'anonymous calls, both projections and permutations')
        return
    if arg=='--collect':
        seal = commit(pins,info,'seal438b.json')
    else:
        seal = load('seal438b.json')
        require(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins)
                and all(seal[k]==v for k,v in info.items()))
    from score438b import score
    doc = dict(seal=seal, **score(rows))
    require(pins == [digest((name,rec['id'],out)) for name,_,rec,out in rows])
    if arg=='--verify':
        require(load('results438b.json')==doc)
    else:
        with (HERE/'results438b.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    print('all checks passed', flush=True)


if __name__ == '__main__':
    main()
