"""Measure local Python call costs by replaying the input tape. No endpoint or payload use."""
from hashlib import sha256
from pathlib import Path
from random import Random
from time import perf_counter_ns
import sys
import measure138 as m
from measure138 import Query, Histories, Completion, check, digest, read, HERE, LAB, pack, save, coded, unpack
from phase_request_preview import preview, consume
from phase_request_history import ALL, LIMIT

COST = 'preview138b_trace'
NAMES = ('direct','checked','wrong','common','missing','other','expired')


def run(rows, idx, model, tape, old=None):
    sealed, answers = m.replay(rows,'clean',idx,'lineage',model,tape)
    check(sealed==tape)
    answers = iter(answers)
    times = None if old is None else iter(unpack(old[1]))
    rng = Random(1384000+idx)
    roots = set()
    objects = {}
    monitor = Histories('lineage')
    stamps = sha256()
    out, costs = [], []
    for t, block in m.groupby(rows,lambda row:row[0]):
        group = []
        for tick,(req,sid,obj,verb),(after,status) in block:
            resource = objects.setdefault(obj,len(objects))
            owner = Query(req,sid,resource,verb)
            is_pair = len(roots)==2 and sid in roots
            order = [0,1]
            rng.shuffle(order)
            dt = [0,0]
            values = [None]*len(NAMES)
            for k in order:
                start = perf_counter_ns()
                packet = preview(monitor,model,Query(req,sid,resource,verb),tick)
                if k:
                    issued = perf_counter_ns()-start if times is None else 0
                    value = consume(packet,owner,tick+issued,tick+issued,live=True)
                else:
                    value = packet.answer.phases
                elapsed = perf_counter_ns()-start
                values[k] = value
                dt[k] = elapsed
            if times is not None:
                dt = next(times)
            check(all(type(x) is int and x>0 for x in dt))
            if dt[1]>=LIMIT:
                values[1] = ALL
            check(values[0]==next(answers)[1].phases)
            check(values[1]==(ALL if dt[1]>=LIMIT else values[0]))
            now = tick+dt[1]
            if is_pair:
                other, = roots-{sid}
                altered = owner._replace(before=other)
                wrong = preview(monitor,model,altered,tick)
                values[2] = consume(wrong,owner,now,now,live=True)
                values[3] = consume(wrong,altered,now,now,live=True)
                check(values[2]==ALL)
            values[4] = consume(packet,None,now,now,live=True)
            values[5] = consume(packet,owner._replace(request=req+'!'),now,now,live=True)
            values[6] = consume(packet,owner,now,tick+LIMIT,live=True)
            check(values[4:]==[ALL]*3)
            group.append(Completion(owner,after,status))
            stamps.update(pack([dt,values,order]))
            costs.append(dt)
            out.append((dt,values))
        monitor.commit(t,tuple(group),complete=True)
        for value in group:
            roots.discard(value.query.before)
            roots.add(value.after)
        check(monitor.valid and len(roots)<=2)
    check(next(answers,None) is None and (times is None or next(times,None) is None))
    actual = [stamps.hexdigest(),coded(costs)]
    check(old is None or old==actual)
    return actual,out


def capture(root,flags):
    trace = read(m.TRACE)
    prior = None if flags else read(COST)
    check(digest(HERE/(m.TRACE+'.json'))=='6cecc3b37577f3d09edace07247d175df9eb002636707c5bca296ceb2531c3ef')
    doc = dict(files={p.name:digest(p) for p in (Path(__file__),HERE/'PLAN138B.md',
                 LAB/'phase_request_preview.py',HERE/(m.TRACE+'.json'))},runs=[])
    model = m.weights()
    for i,run_data in enumerate(m.source(root)):
        item,_ = run(m.incoming(run_data),i,model,trace['runs'][i]['clean/lineage'],
                     None if flags else prior['runs'][i])
        doc['runs'].append(item)
    check(len(doc['runs'])==12)
    save(COST,doc,flags)


if __name__ == '__main__':
    capture(Path(sys.argv[1]),sys.argv[2:])
