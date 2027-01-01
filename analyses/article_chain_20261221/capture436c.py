"""436C. Paired executor clocks for a one-use table of all next operations."""
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture436 as base
from capture436 import require, perform, observe, digest, commit, MODES, N
from phase_prepared_step436 import Prepared

METHODS = ('last','consumed','prepared')
preparation = []


def trial(db,model,rng,op,histories,target,changed,rotated):
    step = rng.sample(range(1,2**30),2)
    owners = rng.sample(range(1,2**30),2)
    entries = [(s,rng.randrange(1,2**30),k) for s,k in zip(step,owners)]
    previous,current = rng.sample(range(1,2**30),2)
    transport = current if rotated else previous
    order = [entries[1-(target^changed)],entries[target^changed]]
    history = [dict(zip(step,h)) for h in histories]
    arms = [None] + [(mode,m) for mode in range(2) for m in METHODS]
    # Keep the original randomized positions of steps, workers and sides.
    order_rng.shuffle(arms)
    discard = list(range(13))
    rng.shuffle(discard)
    outcomes = {}
    for arm in arms:
        for table in ('pending','finished','accepted','delivered','audit'):
            db.execute('DELETE FROM '+table)
        db.executemany('INSERT INTO finished(transport,step,revision,owner) VALUES(?,?,?,?)',
                       [(previous,*entry) for entry in order])
        last,session = db.execute(
            'SELECT step,transport FROM finished ORDER BY seq DESC LIMIT 1').fetchone()
        require((last!=step[target])==changed and (session!=transport)==rotated)
        watcher = None
        if arm is not None:
            k,m = arm
            start = now()
            if m=='prepared':
                watcher = Prepared(model,sorted((s,v,history[k][s]) for s,v,_ in entries))
            else:
                watcher = observe(m,model,[(s,v) for s,v,_ in entries],history[k],
                                  last,session!=transport,None)
            preparation.append((k,m,now()-start))
        dest,v = perform(db,step[target],op,transport,watcher)
        require(dest==owners[target])
        outcomes[arm] = v
    for mode,h in enumerate(histories):
        expected = [model.table.get((x,op),base.ALL) for x in h]
        require(outcomes[mode,'consumed'][:2]==outcomes[mode,'prepared'][:2]==(expected[target],1))
        require(outcomes[mode,'last'][:2]==(expected[target^changed],1-2*changed))
    return outcomes[None], tuple(tuple(outcomes[k,m] for m in METHODS) for k in range(2))


def statistics(rows):
    by_method = {}
    for k in range(2):
        for j,m in enumerate(METHODS):
            setup = [d for mode,name,d in preparation if k==mode and name==m]
            require(len(setup)==2*N)
            timings = []
            for _,_,pairs in rows:
                for _,_,_,sides in pairs:
                    for (ctrl,bundle) in sides:
                        _,_,since,accept,lead = bundle[k][j]
                        margin = min(ctrl[0]-since,ctrl[1]-accept,lead)
                        timings.append((ctrl[0],ctrl[1],since,accept,lead,margin))
            out = {}
            for name,col in zip(('setup','control_start','control_commit','start','commit','lead','margin'),
                                [setup,*zip(*timings)],strict=True):
                t = sorted(col)
                out[name] = [t[(len(t)*p-1)//100] for p in (5,50,95,99,100)]
            out['margin_gt_50us'] = sum(a[-1]>50000 for a in timings)
            by_method[MODES[k]+'/'+m] = out
    return by_method


order_rng = Random(43603)


def main():
    smoke = sys.argv[1:]==['--smoke']
    require(smoke or sys.argv[1:]==['--collect'])
    # Reuse the same archive, allocation, matching, clocks and scoring rules.
    base.trial,base.METHODS = trial,METHODS
    rows = base.capture(smoke)
    if smoke:
        print('20 pairs, 280 admissions verified')
        return
    hashes = [digest(r) for r in rows]
    clocks = statistics(rows)
    header = dict(pairs=N,admissions=N*2*(1+len(MODES)*len(METHODS)),seed=436,
                  order_seed=43603,python=sys.version.split()[0],sqlite=sqlite3.sqlite_version,
                  timing=digest(clocks),setup=digest(preparation))
    seal = commit(hashes,header,'seal436c.json')
    doc = dict(seal=seal,timing_ns=clocks,**base.grade(rows))
    require(hashes==[digest(r) for r in rows])
    reference = json.loads((HERE/'results436.json').read_bytes())
    for k,methods in doc['results'].items():
        for m,data in methods.items():
            previous = reference['results'][k]['consumed' if m=='prepared' else m]
            for group,v in data['calls'].items():
                require(v[:7]==previous['calls'][group][:7])
            for group,v in data['pairs'].items():
                require(v[:3]==previous['pairs'][group][:3])
    with (HERE/'results436c.json').open('x',encoding='utf8',newline='\n') as out:
        json.dump(doc,out,sort_keys=True,indent=1)
        out.write('\n')
    for k,v in doc['results'].items():
        print(k,{m:r['pairs']['all'] for m,r in v.items()})


if __name__=='__main__':
    main()
