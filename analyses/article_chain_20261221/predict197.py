"""Passive replay with a separate observation of the previous SQLite read.

No reference phase, actor type, service status or episode boundary is read
here. Serial receiver replay. Local time includes the simulated handoff,
not original service execution, network latency or device clocks.
"""
from collections import Counter
import base64
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as clock
import zlib

import predict194b as p
from score194b import SEAL
from predict194b import LAB, HERE, check, digest, c, saved, save, models, LIMITS
from phase_request_repair import Report, Answer, Hint, Stream

SCOPE = tuple(p.p.SCOPE)
FAULTS = ('intact', 'new', 'other', 'absent', 'flip', 'shared', 'joint')
RULES = ('trust', 'early', 'receiver')
TIMED = ('intact', 'new', 'other')
SEED = 197301


def pins():
    check(digest(HERE/'sealed194b.json') == SEAL)
    return dict(p.pins(), estimates=SEAL, **{x.name:digest(x) for x in
                (HERE/'PLAN197.md', Path(__file__), LAB/'phase_request_repair.py')})


def decode(row, gen, serial, hint):
    """Object of the archived 256-row read, solely on the receiver side."""
    check(len(row) == 4 and all(type(z) is int for z in row))
    g, s, first, total = row
    check((g,s) == (gen,serial) and first > 0 and (first-1)%256 == 0)
    check(total == 256*(first-1)+32896)
    location, method = divmod((first-1)//256, 2)
    service, obj = divmod(location, 256)
    check(service == hint.service and hint.method == ('GET','POST')[method])
    return obj


def batches(root):
    """Verify physical receipt positions without using the scoring reader."""
    rng, gen, first = Random(saved.run.SEED), 4, 5
    for i, mode, groups, tape, lost in p.p.samples(root):
        positions = []
        for n in saved.a.SIZES:
            for k, (_, batch) in enumerate(groups):
                seq = list(range(5))
                rng.shuffle(seq)
                if n == 256:
                    check(seq == tape[k][0] and len(tape[k][1]) == 5)
                    idx = seq.index(2)
                    positions.append((gen+idx+1, first+idx*len(batch)))
                gen += 5
                first += 5*len(batch)
        if mode != 'clean':
            yield i, mode, groups, tape, lost, positions
    check((gen,first) == (4+5120*30, 5+6088*30))


def alternatives(groups, lost):
    """Same substitute in all arms. Never use another member of the open group."""
    seen, other = {}, {}
    for _, batch in groups:
        for j, item, _ in batch:
            if lost[j]:
                other[j] = next((v for v in reversed(seen.get(item.service, {}))
                                 if v != item.query.resource), 1_000_000+j)
        for j, item, _ in batch:
            row = seen.setdefault(item.service, {})
            row.pop(item.query.resource, None)
            row[item.query.resource] = None
    return other


def propose(fault, obj, j, other):
    if fault == 'absent':
        return None
    if fault == 'other':
        return other[j]
    return 1_000_000+j if fault in ('new','shared','joint') else obj


def coded(v):
    return base64.b64encode(zlib.compress(bytes(v), 9)).decode('ascii')


def replay(groups, tape, lost, positions, other, model, fault, rule, timed=False):
    owner = Stream(SCOPE, *model, LIMITS)
    scores, log, series = [], Counter(), []
    for k, (at, batch) in enumerate(groups):
        # Logical clocks to separate phases of the harness. No time claim.
        tick = at+10
        fields = tuple(Hint(x.query.request, x.query.before, x.query.method, x.service)
                       if lost[j] else x for j, x, _ in batch)
        links = tuple(x for _,_,x in batch)
        start = clock() if timed else 0
        choices = owner.begin(tick, fields, complete=True)
        early = {}
        for (j, item, _), choice in zip(batch, choices, strict=True):
            if choice.question:
                q = choice.question
                source = item.query.resource if fault != 'joint' else 1_000_000+j
                early[q.hint.request] = Answer(q, source in q.members, tick+1)
        masks = owner.issue(tick+2, early)
        issued = clock() if timed else 0
        check(owner.valid)
        scores.extend(masks)
        # No result from any member of this group has entered its estimates.
        questions = owner.questions() if rule == 'receiver' else {}
        reports, replies = {}, {}
        gen, serial = positions[k]
        receipts = tape[k][1][2][4]
        check(len(receipts) == len(fields))
        for pos, ((j,item,_), field) in enumerate(zip(batch,fields,strict=True)):
            if not lost[j]:
                continue
            rid, obj = field.request, item.query.resource
            proposed = propose(fault, obj, j, other)
            if proposed is not None:
                reports[rid] = Report(SCOPE,tick,field,proposed,tick+3)
            if rid in questions:
                q = questions[rid]
                actual = decode(receipts[pos], gen, serial+pos, field)
                check(obj == actual)
                value = proposed if fault in ('shared','joint') else actual
                replies[rid] = Answer(q, (value in q.members) != (fault=='flip'), tick+3)
        updates = owner.close(links, tick+4, reports, replies, verify_early=rule!='trust')
        end = clock() if timed else 0
        check(owner.valid and updates is not None and len(updates)==sum(lost[j] for j,_,_ in batch))
        if timed:
            series.append((issued-start,end-issued))
        log.update(early=len(early), repeat=len(replies),
                   members=sum(len(q.members) for q in questions.values()))
        for j, item, _ in batch:
            if not lost[j]:
                continue
            rid, obj = item.query.request, item.query.resource
            proposed = propose(fault, obj, j, other)
            change = updates[rid]
            wrong = proposed is not None and proposed != obj
            log.update(hidden=1, substituted=int(wrong), refused=int(change.resource is None),
                       missing=int(proposed is None), accurate=int(change.resource==obj),
                       incorrect=int(change.resource is not None and change.resource!=obj),
                       caught=int(wrong and change.status!='consistent'),
                       missed=int(wrong and change.status=='consistent'),
                       fixed=int(wrong and change.resource==obj),
                       filled=int(proposed is None and change.resource==obj),
                       harmed=int(proposed == obj and change.resource!=obj),
                       existing=int(wrong and proposed < 1_000_000))
    check(len(scores)==len(lost) and log['hidden']==sum(lost))
    check(log['missed']+log['caught']==log['substituted'])
    check(log['accurate']+log['incorrect']+log['refused']==log['hidden'])
    return dict(masks=coded(scores),log=log), series


def forecasts(root, *, measurement=False, expected=None):
    frozen = pins()
    baseline, model = c.read('sealed194b'), models()
    check(baseline['pins']==p.pins())
    rng = Random(SEED)
    records, measurements = {}, {}
    for i,mode,groups,tape,lost,positions in batches(root):
        key = f'{mode}/{i}'
        original = baseline['records'][key]['columns'][0]
        other = alternatives(groups, lost)
        arms = [(f,r) for f in (TIMED if measurement else FAULTS) for r in RULES]
        rng.shuffle(arms)
        for fault, rule in arms:
            tag = f'{key}/{fault}/{rule}'
            rec, spans = replay(groups,tape,lost,positions,other,model,fault,rule,measurement)
            if fault == 'intact' or (fault=='flip' and rule!='receiver'):
                check(rec['masks']==original)
            if measurement:
                check(rec==expected['records'][tag] and len(spans)==len(groups))
                measurements[tag]=saved.a.c.p.p.coded(spans)
            else:
                records[tag]=rec
        print('checked', key, flush=True)
    check(pins()==frozen)
    if measurement:
        check(len(measurements)==216)
        return dict(pins=frozen, seed=SEED, timings=measurements)
    check(len(records)==504)
    return dict(pins=frozen, seed=SEED, records=records)


if __name__ == '__main__':
    save('sealed197', forecasts(Path(sys.argv[1])), sys.argv[2:])
