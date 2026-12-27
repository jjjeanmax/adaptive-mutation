"""Passive audit of the frozen numerical masks in 244, independent of delivery.

The archive supplies the task partition only for conditional replay. Never
choose a rule on the basis of these labels. Results are descriptive counts.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

import score244 as a
from score244 import HERE, check
from phase_request_direct import adjusted
from phase_request_handler_history import COUNT, signature
from phase_request_relative_span import extend, update
from phase_request_worker_history import Call, GAP

OUT = HERE / 'pairs245.json'
SCORES = 'f0e3ff1a883bcfebc4c634dc2880ccb768868879904bc2363b79797f44eac83a'
digest = a.h.old.a.c.digest


@dataclass(frozen=True)
class Trace:
    raw: int
    scaled: int
    answer: int
    without_extension: int
    alone: int
    shape: str
    mixed: bool
    parallel: bool
    cross_mixed: bool
    same_count: int
    kind: int
    sig: tuple | None
    tail: tuple
    scale: tuple | None


def shape(methods, owners, owner):
    """Distinguish a second task from a second verb within this task."""
    own = [v for v,k in zip(methods, owners, strict=True) if k == owner]
    check(own)
    mixed = len(set(own)) > 1
    parallel = len(set(owners)) > 1
    group = 'two' if parallel else 'one'
    suffix = 'mixed' if mixed else 'repeat' if len(own)>1 else 'single'
    return group+'_'+suffix, mixed, parallel, len(own)


def trace(state, q, seat, verbs, owners, at, reply):
    group, mixed, parallel, width = shape(verbs, owners, seat)
    cross = parallel and len(set(verbs))>1
    h = state.histories[seat]
    valid = h.last >= 0 and 0 < at-h.last <= GAP
    if not valid:
        check(reply.main == 63)
        return Trace(63,63,63,63,63,group,mixed,parallel,cross,width,q.kind,None,(),None)
    run = None if mixed else update(h.run,q.method,at)
    if run and h.interrupted:
        run = (*run[:4],0)
    raw = h.engine.model.infer(h.past,q.method,q.service,q.kind)
    scaled = extend(raw,run)
    prior = h.engine._infer(q,h.past,run,width==1 and h.transfer)
    check(raw[0]!=8 or scaled == prior)
    known = state.live.get(q.before)==seat

    def finish(pair):
        return adjusted(pair, q, at, 0, h.kept, state.notice)[0] if known else 63

    check(finish(prior)==reply.main)
    # Remove *only* the widening of q3. Keep all other safeguards and all
    # future closed histories unchanged. Predictions do not enter a close.
    alternative = finish(raw) if raw[0]==8 and scaled[0]==25 else reply.main
    alone = h.estimate(at,[q],state.notice)[0][0] if known and width>1 else reply.main
    return Trace(raw[0],scaled[0],reply.main,alternative,alone,group,mixed,parallel,cross,
                 width,q.kind,signature(h.past,q.method,q.service,q.kind),
                 tuple((m,s,k%COUNT) for m,s,k in h.past),
                 (run[2]-run[1],run[4]) if run else None)


def replay(rec, i, mode, model, prior, scores):
    seats,batches = a.h.inputs(rec,i,mode)
    state = a.h.FixedSession(seats,model,(object(),object()),2)
    key = f'{mode}/control/{i}'
    saved = a.r.old.decode(a.h.old.unpack(prior['records'][key][0]))
    stamps = bytearray()
    result = []
    for events,owners,close in batches:
        issue = events[-1]
        calls = issue['calls']
        verbs = [c['method'] for c in calls]
        out = a.h.direct(state,events,owners)
        for rec_call,k,answer in zip(calls,owners,out,strict=True):
            old = saved[len(result)]
            current = answer.main,answer.fixed,answer.index+1
            check(current==(old[0],old[1],old[3]) and answer.index==k)
            stamps.extend(current)
            call = Call(*(rec_call[x] for x in ('token','before','method','service','kind')))
            result.append(trace(state,call,k,verbs,owners,issue['at'],answer))
        check(state.close(close))
    check(len(saved)==len(result) and not state.failed)
    check(scores['meta']['verified'][key]==[len(saved),0,sha256(stamps).hexdigest()])
    return result, [b[1] for b in batches]


def count(mask, q):
    return Counter(n=1, correct=int(mask==1<<q), excluded=int(not mask & (1<<q)),
                   uncertain=int(mask.bit_count()>1), wrong=int(mask.bit_count()==1 and mask!=1<<q))


def detail(x, pool):
    matching = Counter(q for q,r in pool if x.sig is not None and r.sig==x.sig)
    return dict(raw=x.raw,scaled=x.scaled,answer=x.answer,alone=x.alone,
                without_extension=x.without_extension,shape=x.shape,cross_mixed=x.cross_mixed,
                preceding_four=x.tail[-4:],kind=x.kind,scale_ns=x.scale,
                same_model_input={f'q{q}':n for q,n in matching.items()})


def changes(pool):
    before, after = [Counter() for _ in range(6)], [Counter() for _ in range(6)]
    altered = Counter()
    for q,x in pool:
        before[q].update(count(x.answer,q))
        after[q].update(count(x.without_extension,q))
        if x.answer!=x.without_extension:
            check((x.raw,x.scaled,x.answer,x.without_extension)==(8,25,25,8))
            altered[f'q{q}'] += 1
    budgets = [p['n']//20-p['excluded'] for p in before]
    return dict(before=before,after=after,changed=altered,remaining_exclusions=budgets,
                excess=[max(0,p['excluded']-p['n']//20) for p in after])


def composition(pool):
    buckets = defaultdict(Counter)
    for q,x in pool:
        for key in ('all',x.shape):
            b = buckets[key]
            b.update(count(x.answer,q))
            b.update(standalone_change=int(x.alone!=x.answer),
                     standalone_right=int(x.alone==1<<q),
                     standalone_excluded=int(not x.alone & (1<<q)),
                     extended_q3=int(x.raw==8 and x.scaled==25))
    return buckets


def by_pair(pool, pairs, coincident):
    both = defaultdict(Counter)
    details = []
    paired = [[],[]]
    for q,l,u in pairs:
        regular, incident = pool[l],pool[u]
        check(regular[0]==0 and incident[0]==q and q!=0)
        x,y = regular[1],incident[1]
        left, right = x.answer==1, y.answer==1<<q
        b = both[f'q{q}']
        b.update(n=1,correct=int(left and right),
                 only_regular_failed=int(not left and right),
                 only_phase_failed=int(left and not right),
                 both_failed=int(not left and not right),
                 without_extension=int(x.without_extension==1 and y.without_extension==1<<q),
                 standalone=int(x.alone==1 and y.alone==1<<q))
        if q==3:
            paired[0].append(regular)
            paired[1].append(incident)
            members = dict(regular=detail(x,pool),phase=detail(y,pool),same_signature=x.sig==y.sig,
                           same_registration=(l,u) in coincident)
            if y.answer==25:
                # Only among the 46 expanded decisions. Drop the service ID
                # and the current kind to inspect overlap of previous rows.
                members['prior_only'] = {str(n):Counter(
                    f'q{label}' for label,v in pool if v.raw==8 and v.scaled==25
                    and v.tail[-n:]==y.tail[-n:]) for n in (4,12,16,24,32,48)}
            details.append(members)
    return dict(outcomes=both,examples=details,regular=composition(paired[0]),
                phase=composition(paired[1]))


def same_tick(rows,refs,widths):
    """Audit the original operation triples after replay. No object names leave."""
    out = defaultdict(Counter)
    j = 0
    for owners in widths:
        part = refs[j:j+len(owners)]
        check(len({ref[0] for ref in part}) == 1)
        if j:
            check(refs[j-1][0] < refs[j][0])
        for offset,k in enumerate(owners):
            x = rows[j+offset]
            own = [entry[8][:3] for entry,slot in zip(part,owners,strict=True) if k==slot]
            mixed = len({v[2] for v in own})>1
            other = len(set(owners))>1
            check((mixed,other,len(own))==(x.mixed,x.parallel,x.same_count))
            label = 'two' if other else 'one'
            label += '_distinct' if len(set(own))>1 else '_repeat' if len(own)>1 else '_single'
            if part[offset][3]==3:
                out[label].update(count(x.answer,3))
                if len({v[8][2] for v in part})>1:
                    out['also_mixed_methods_across_group'].update(count(x.answer,3))
        j += len(owners)
    check(j==len(rows)==len(refs))
    return out


def summarize(pool, pairs, scores, mode, coincident, ticks):
    check(len(pool)==6088 and len(pairs)==524)
    differences = changes(pool)
    paired = by_pair(pool,pairs,coincident)
    for label,v in paired['outcomes'].items():
        old = scores['paired'][mode][label]
        check(v['n']==old['n'] and v['correct']==old['correct'])
    for key,v in scores['totals'].items():
        if key.startswith(mode+'/'):
            for new,old in zip(differences['before'],v['phases'],strict=True):
                check(all(new[k]==old[k] for k in ('n','excluded','correct')))
    expanded = Counter(x.sig for _,x in pool if x.raw==8 and x.scaled==25)
    check(sum(v['n'] for k,v in ticks.items() if not k.startswith('also_')) ==
          differences['before'][3]['n'])
    return dict(extension=differences,pairs=paired,all=composition(pool),
                q3=composition([(q,x) for q,x in pool if q==3]),
                q3_original_operations=ticks,expansion_bucket_sizes=sorted(expanded.values()),
                mixed_by_phase=Counter(f'q{q}' for q,x in pool if x.mixed))


def audit(root):
    check(digest(a.OUT)==SCORES and digest(a.h.OUT)==a.LOCK)
    scores = json.loads(a.OUT.read_bytes())
    check(scores['meta']['pins']==a.h.pins() and scores['program']==digest(Path(a.__file__)))
    a.r.old.edge.order.provenance(root)
    prior = a.r.previous.load()
    model = a.h.old.h.model()
    output = {}
    for mode in a.h.MODES:
        pool, pairs, coincident, ticks = [],[],set(),defaultdict(Counter)
        per_run = []
        for i,rec in enumerate(a.h.old.h.f.m.source(root)):
            observations, widths = replay(rec,i,mode,model,prior,scores)
            refs = a.r.old.reference(rec)
            local,_ = a.r.old.groups(refs)
            coincident.update((l+len(pool),u+len(pool)) for _,l,u,_ in local
                              if refs[l][0]==refs[u][0])
            for label,totals in same_tick(observations,refs,widths).items():
                ticks[label].update(totals)
            pairs.extend((q,l+len(pool),u+len(pool)) for q,l,u,_ in local)
            own = [(ref[3],record) for ref,record in zip(refs,observations,strict=True)]
            change = changes(own)
            if all(p['n'] for p in change['before']):
                per_run.append(dict(index=i,q4_n=change['before'][4]['n'],
                                    q4_excess=change['excess'][4],changes=change['changed']))
            pool.extend(own)
        output[mode] = summarize(pool,pairs,scores,mode,coincident,ticks)
        output[mode]['full_runs'] = per_run
    deps = [Path(__file__),HERE/'model222.json',HERE/'score138.py',HERE/'score199.py',
            HERE/'pairs183.py',a.h.old.DEST,a.OUT,a.h.OUT]
    deps += [a.h.old.a.LAB / ('phase_request_'+name+'.py') for name in
             ('relative_span','direct','handler_history','source_choice','attempt_history')]
    return dict(pins={f.name:digest(f) for f in deps},modes=output,corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(a.r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
