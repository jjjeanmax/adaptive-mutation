"""Paired closed service pilot. No protective actions. Data never leave RAM."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now, sleep

sys.path.insert(0,str(Path(__file__).absolute().parent))
from trial357 import HOME, TTL, hashtext, encode, percentile
from sql358 import Store, Statement, version
from workflow_phase_review.task_bound_statement import Accepted, ActiveCommand, Evidence, PHASES

MODES = ('clean','missing','stale','cancel','empty')
ORDER = ('carry','assignment','command','combined')


def intake(item, ticket, link):
    return Evidence(item,ticket,link)


def run(store, observer, serial, before, after, plan, measured):
    first, last, hot, size, mode = plan
    old, new = Accepted('desk',serial), Accepted('desk',serial+1)
    original = intake(old,*before)
    with observer.dispatch(old,store.hot[first],store.hot):
        if measured:
            previous = observer.observe(store.hot[first],original)[2]
    # The switch and the following operations have the same ordering
    # without observation. The input and result are hidden from the observer.
    start = now()
    active = intake(new,*after)
    offered = original if mode=='stale' else None if mode=='missing' else active
    catalog = store.hot if hot else store.pair()
    cmd = catalog[last]
    with observer.dispatch(new,cmd,catalog):
        if mode=='cancel':
            observer.withdraw()
        if measured:
            received = observer.observe(cmd,offered)
            delivery = now()-start
        if mode!='cancel':
            read = now()-start
            data = store.fetch(size)
            cmd.bind(data,int(mode!='empty'))
            launch = now()-start
            found,stored = store.execute(cmd)
        else:
            read = launch = found = stored = None
    if not hot:
        for obj in catalog:
            obj.retire()
    record = (read,launch,found,stored)
    return (record,(previous,*received),delivery) if measured else record


def collect(seed,smoke):
    rng = Random(seed)
    store = Store()
    observer = ActiveCommand('desk',Statement.shape)
    idx = 0
    calls,ledger = [],[]
    schedule = list(product(range(1 if smoke else 12),MODES,*([range(2)]*5)))
    rng.shuffle(schedule)
    try:
        # Last role is crossed within matched pairs, not deterministically swapped.
        work = [(pair,*p,role) for pair,p in enumerate(schedule) for role in (0,1)]
        rng.shuffle(work)
        for pair,rep,mode,oldrole,oldop,op,hot,size,role in work:
            def credentials(kind):
                uid = '%032x'%rng.getrandbits(128)
                return (None,uid) if kind else (uid,None)
            before,after = credentials(oldrole),credentials(role)
            first = rng.randrange(2)
            for observed in (first,1-first):
                idx += 2
                result = run(store,observer,idx,before,after,(oldop,op,hot,size,mode),observed)
                if observed:
                    timed,predictions,delivery = result
                else:
                    control = result
            calls.append((idx, predictions, delivery, *timed[:2], *control[:2]))
            ledger.append((pair,mode,oldrole,oldop,op,hot,size,role,first,timed,control))
    finally:
        store.close()
    return calls,ledger


def score(calls,ledger):
    totals,phase,detail,change = [defaultdict(Counter) for _ in range(4)]
    pairs = defaultdict(list)
    times = defaultdict(list)
    audit = Counter()
    for (_,prediction,delivery,*limits), record in zip(calls,ledger,strict=True):
        pair,mode,oldrole,oldop,op,hot,size,role,first,timed,control = record
        read,launch,found,stored = timed
        c_read,c_launch,c_found,c_stored = control
        assert limits == [read,launch,c_read,c_launch]
        assert (found,stored)==(c_found,c_stored)
        if mode=='cancel':
            assert read is launch is c_read is c_launch is found is stored is None
            for name,p in zip(ORDER,prediction,strict=True):
                totals[mode+'/'+name].update(n=1,retired=int(p==PHASES),singleton=int(len(p)==1))
            continue
        assert 0<delivery<=read<launch and 0<c_read<c_launch
        if delivery == read:
            audit['clock_tie_'+mode] += 1
        if mode=='empty':
            assert not found and not stored
            audit['no_effect'] += 1
        else:
            assert (found,stored)==((True,0) if not op else (False,(64,65536)[size]))
            audit['selected' if found else 'inserted'] += 1
        truth = ('q5' if op else 'q3') if role else 'q0'
        rd = delivery < min(read,c_read,TTL)
        sql = delivery < min(launch,c_launch,TTL)
        for name,p in zip(ORDER,prediction,strict=True):
            hit = p==(truth,)
            # The obsolete pre-switch value is available earlier but is
            # never a valid confirmation of the new version.
            row = dict(n=1,correct=int(hit),excluded=int(truth not in p),
                       ambiguous=int(len(p)>1),before_read=int(rd and hit and name!='carry'),
                       before_step=int(sql and hit and name!='carry'))
            tag = mode+'/'+name
            totals[tag].update(row)
            phase[tag+'/'+truth].update(row)
            pairs[tag,pair].append((role,hit,rd and hit and name!='carry',sql and hit and name!='carry'))
            if name in ('carry','combined') and mode=='clean':
                change[name+f'/role{int(role!=oldrole)}/op{int(op!=oldop)}'].update(row)
        if mode=='clean':
            for k in (('cached' if hot else 'new'),('small' if not size else 'large'),
                      ('observer_first' if first else 'control_first')):
                detail[k].update(row)
            for kind,t in zip(('delivery','read','step','control_read','control_step',
                               'margin_read','margin_step','overhead'),
                              (delivery,read,launch,c_read,c_launch,c_read-delivery,
                               c_launch-delivery,launch-c_launch),strict=True):
                times[('cached' if hot else 'new')+'/'+kind].append(t)
    joint = defaultdict(Counter)
    for (tag,pair),v in pairs.items():
        assert len(v)==2 and sum(x[0] for x in v)==1
        joint[tag].update(n=1,both=int(all(x[1] for x in v)),read=int(all(x[2] for x in v)),
                          step=int(all(x[3] for x in v)))
    return dict(total=totals,phase=phase,detail=detail,change=change,pairs=joint,audit=audit,
                us={k:[percentile(v,p) for p in (0.05,0.5,0.95,1)] for k,v in times.items()})


def main():
    assert len(sys.argv)==2 and __debug__
    seed = sys.argv[1]
    smoke = seed=='--smoke'
    p = HOME/'SEAL358.md'
    assert smoke or (len(seed)==40 and int(seed,16)>0 and not p.exists())
    calls,ledger = collect(seed,smoke)
    seal = hashtext(encode(calls))
    if not smoke:
        print(encode(dict(seed=seed,n=len(calls),forecasts_sha256=seal)),flush=True)
        for _ in range(1200):
            if p.is_file() and seal in p.read_text('utf8'):
                break
            sleep(1)
        else:
            raise TimeoutError('no matching seal')
        assert seal==hashtext(encode(calls))
    result = score(calls,ledger)
    if smoke:
        print(version(),len(calls),result['audit'],result['total']['clean/combined'])
    else:
        print(encode(dict(seed=seed,sqlite=version().decode(),sha256=seal,**result)),flush=True)


if __name__=='__main__':
    main()
