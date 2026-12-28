"""Evaluate the coverage of exact TRAIN support before any deployment."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import json
import sys
import refine293c as previous
from refine293c import (new, prior, protocol, HERE, a, check, verify_or_write, LOCK,
                        choices, ordinary, control_rows, record, passes)
from phase_request_support import TrainingSupport, MODES

OUT = HERE/'support293s.json'
ARMS = ('prior','refined',*MODES)


def train(folder):
    def generate():
        for _,kind,options,lane,q in new.fit.f.visits(folder,'train'):
            for s in new.rule.candidates(options,kind):
                if s[lane] is not None:
                    yield s[lane],s[1-lane],q
    return TrainingSupport(generate())


def evaluate(model, base, pair, idx, states):
    ref = choices(base,pair,idx)[1]
    result = model.estimate(base,pair,idx,states)
    check(all(t in (ref,base) for t in result))
    return (base,ref,*result)


def benign(model, control):
    p = ordinary.p
    check(a.c.digest(ordinary.c.DEST) == ordinary.BASE)
    check(json.loads(ordinary.c.DEST.read_bytes())['pins'] == ordinary.c.pins())
    base = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    forest = new.fit.load()
    table = defaultdict(lambda: defaultdict(Counter))
    for count,n,first,case in product(ordinary.LENGTHS,ordinary.LENGTHS,(0,1),ordinary.CASES):
        predicted = list(control_rows(forest,count,n,first,case,include_features=True))
        for same in (True,False):
            old = ordinary.replay(base,count,n,first,same,case)
            key = ('same/' if same else 'different/') + case
            for (second,j,initial,_,_), (s,k,pair,idx,_,obs) in zip(old,predicted,strict=True):
                check((second,j) == (s,k))
                values = evaluate(model,initial,pair,idx,obs)
                for arm, ans in zip(ARMS,values,strict=True):
                    for label in (key, key+('/second' if s else '/first')):
                        record(table[label][arm], 0, initial, ans)
    for label, rows in table.items():
        for arm in ARMS[:2]:
            check(control['routine'][label][arm] == rows[arm])
    return table


def archive(root, model, control):
    check(a.c.digest(new.OUT) == LOCK and a.c.digest(prior.p.DEST) == prior.LOCK)
    forecasts = json.loads(new.OUT.read_bytes())
    history = json.loads(prior.p.DEST.read_bytes())
    check(forecasts['pins'] == new.pins() and history['pins'] == prior.p.pins())
    protocol.order.provenance(root)
    table = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in prior.MODES:
            rows = new.decode(forecasts['records'][f'r08b/{i}/{mode}'])
            older = prior.p.unpack(history['records'].pop(f'{i}/{mode}'))
            frames = new.c.frames(rec,'r08b',i,mode)
            answers = []
            for row,old,frame in zip(rows,older,frames,strict=True):
                idx = row[10] if row[10]<2 else None
                states = {tuple(None if z is None else z[:new.pc.WIDTH] for z in h)
                          for h in new.c.options(*frame)}
                answers.append(evaluate(model,old[1],row[:2],idx,states))
            refs = protocol.reference(rec)
            order = protocol.order.ordering(rec)
            pairs,first = protocol.groups(refs)
            for view in protocol.VIEWS:
                phase = protocol.phases(refs,order,view)
                for col,arm in enumerate(ARMS):
                    values = [z[col] for z in answers]
                    tab = table[f'{mode}/{view}'][arm]
                    six = [Counter() for q in range(6)]
                    for j,(r,q,z) in enumerate(zip(refs,phase,values,strict=True)):
                        base = answers[j][0]
                        record(six[q],q,base,z)
                        for key in ['all',f'q{q}']+['first']*(j in first)+['positive']*(r[0]<r[1]):
                            record(tab[key],q,base,z)
                    if all(t['n'] for t in six):
                        tab['full_runs'].update(n=1,passed=passes(six))
                        tab['by_run'][str(i)] = passes(six)
                    for q,l,h,_ in pairs:
                        check(phase[l] == 0 and phase[h] == q)
                        correct = values[l] == 1 and values[h] == 1 << q
                        could = refs[l][0] < refs[l][1] and refs[h][0] < refs[h][1]
                        for key in ('pairs',f'pair_q{q}'):
                            tab[key].update(n=1,correct=int(correct),positive=int(could),
                                            possible=int(could and correct))
    check(not history['records'])
    for key, scenarios in table.items():
        for arm in ARMS[:2]:
            check(scenarios[arm] == control['raw'][key][arm])
    return table


def run(folder, root):
    model = train(folder)
    digest = a.c.digest(previous.OUT)
    check(digest == json.loads((HERE/'aliases293d.json').read_bytes())['control'])
    control = json.loads(previous.OUT.read_bytes())
    routine = benign(model,control)
    archive_scores = archive(root,model,control)
    gates = {}
    for arm in MODES:
        gates[arm] = dict(
            improved=all(v[arm]['pair_q3']['correct'] > v['prior']['pair_q3']['correct']
                         for k,v in archive_scores.items() if k.endswith('/primary')),
            no_new_errors=all(v[arm]['all']['new_exclusions'] == 0 for v in archive_scores.values()),
            retained_runs=all(v[arm]['by_run'][j] >= n for v in archive_scores.values()
                              for j,n in v['prior']['by_run'].items()),
            routine=all(v[arm]['new_exclusions'] == 0 for v in routine.values()))
    return dict(raw=archive_scores, routine=routine, criteria=gates, prior=digest,
                histories=len(model.own), pairs=len(model.joint), delivery=None, external=None)


if __name__ == '__main__':
    check(sys.argv[3:] in ([], ['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
