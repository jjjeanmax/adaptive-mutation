"""Streaming comparison of alternative histories. Do not read phase references."""
from collections import Counter
import heapq
from pathlib import Path
import sys

import predict206 as p
from stream206 import FROZEN, check, HERE, digest, save, v
from phase_request_alternatives import AlternativeStream
from phase_request_series import Intake, Link
from phase_request_history import Query

CONFLICT = ('service','receiver','alternate')
FAULTS = ('clean', *CONFLICT, 'drop_receiver','drop_service','drop_both','shared','wrong_alone')
METHODS = ('reset','union','solo')
CHANNELS = ('early','absent')


def pins():
    paths = (Path(__file__),HERE/'PLAN218B.md',p.LAB/'phase_request_alternatives.py',
             HERE/'live204.json',HERE/'live204.py',HERE/'measure138.py')
    check(digest(HERE/'sealed206.json')==FROZEN and digest(HERE/'live204.json')==v.prev.previous.RAW)
    return dict(model=p.pins(),prior=FROZEN,**{x.name:digest(x) for x in paths})


def change(code, receipt, case, occurrence):
    check(case in FAULTS)
    if case=='alternate':
        case = 'receiver' if occurrence%2 else 'service'
    wrong = 401 if code==200 else 200
    if case in ('service','shared','wrong_alone'):
        code = wrong
    if receipt and case in ('receiver','shared'):
        receipt = receipt._replace(code=wrong)
    if case in ('drop_receiver','drop_both','wrong_alone'):
        receipt = None
    if case in ('drop_service','drop_both'):
        code = None
    return code,receipt


def replay(scope, models, data, lost, faults, channel, case, method):
    check(method in METHODS and channel in CHANNELS and case in FAULTS)
    raw, groups, stamps, receipts = data
    check(len(raw)==len(lost)==len(faults)==len(stamps))
    stream = (p.PhaseStream(scope,*models) if method=='reset'
              else AlternativeStream(scope,*models,allow_single=method=='solo'))
    queue,values = [],[]
    changes = questions = 0
    history = Counter()
    for at,batch in groups:
        tick = at+10
        observed = stamps[batch[0][0]]
        check(all(stamps[j]==observed for j,_,_ in batch))
        while queue and queue[0].arrived<observed:
            stream.receipt(heapq.heappop(queue).event,verified=True)
        fields = tuple(v.p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if lost[j] else x for j,x,_ in batch)
        choices = stream.begin(tick,observed,fields,complete=True)
        replies = {}
        for (_,x,_),choice in zip(batch,choices,strict=True):
            q = choice.question
            if q:
                questions += 1
                if channel=='early':
                    replies[q.hint.request] = v.m.p.Answer(q,x.query.resource in q.members,tick+1)
        result = stream.issue(tick+2,replies,trusted=True)
        check(stream.valid and len(result)==len(batch))
        if method!='reset':
            history.update('overflow' if e.overflow else str(e.histories) for e in result)
        codes = {}
        for (j,x,link),answer in zip(batch,result,strict=True):
            check(j==len(values) and 1<=answer.phases<=63)
            values.append(answer.phases)
            rid = x.query.request
            code = raw[j][2][1]
            record = receipts.get(rid)
            if faults[j] and case!='clean':
                code,record = change(code,record,case,changes)
                changes += 1
            if code is not None:
                codes[rid] = code
            if record:
                heapq.heappush(queue,p.Delivery(record.arrived,j,record))
        check(stream.close(tuple(link for _,_,link in batch),tick+4,codes,verified=True))
    check(stream.valid and len(values)==len(raw))
    return values,dict(questions=questions,altered=changes,histories=history,events=stream.counts)


def local(models):
    # The numerical reads and their completion times were recorded in 204.
    # Each successful read gets two modeled 200 codes before injecting faults.
    results = {}
    for case in FAULTS:
        for index in (range(4) if case!='clean' else [-1]):
            for method in METHODS:
                results[f'{case}/{index}/{method}'] = []
    for seq,(_,hidden,_) in zip(p.c.read('live204')['records'],v.live.design(),strict=True):
        raw,groups,times,receipts = [],[],[],{}
        scope = tuple(seq[0][0][:3])
        for j,(key,_,_,run) in enumerate(seq):
            w = v.live.Work(*key)
            check(scope==w[:3])
            ts = run[0]
            check(ts[5]>=ts[1])
            x = Intake(Query(w.request,w.session,w.resource,'GET'),w.service)
            groups.append((ts[1],((j,x,Link(w.request,w.session)),)))
            raw.append((None,None,(None,200)))
            times.append(ts[1])
            receipts[w.request] = p.Completed(scope,w.request,w.session,w.session,200,ts[5])
        check(len(times)==4)
        for key,output in results.items():
            case,index,method = key.split('/')
            flags = [i==int(index) for i in range(4)]
            values,_ = replay(scope,models,(raw,groups,times,receipts),[hidden]*4,
                              flags,'early',case,method)
            output.extend(values)
    check(all(len(x)==512 for x in results.values()))
    return {k:v.m.p.coded(row) for k,row in results.items()}


def unit(args):
    i,rec = args
    models = p.build()
    prior = p.c.read('sealed206')
    jobs = {}
    data = p.source(rec)
    for j,row in enumerate(data[0]):
        receipt = data[3].get(row[1][0])
        check(receipt is not None and receipt.arrived>=data[2][j])
    for mode in v.MODES:
        lost = tuple(v.p.archives.m.losses(len(data[0]),mode,i))
        for channel in CHANNELS:
            base = None
            for case in FAULTS:
                outputs = {}
                for method in METHODS:
                    key = f'{mode}/{i}/{channel}/{case}/{method}'
                    vals,stats = replay(v.m.p.SCOPE,models,data,lost,lost,channel,case,method)
                    outputs[method] = vals
                    jobs[key] = dict(masks=v.m.p.coded(vals),**stats)
                if case=='clean':
                    check(outputs['reset']==outputs['union'])
                    base = outputs['reset']
                if case in CONFLICT:
                    check(all(x|y==x for x,y in zip(outputs['union'],base,strict=True)))
                if case in ('drop_service','drop_receiver','drop_both','wrong_alone','shared'):
                    check(outputs['union']==outputs['reset'])
                expected = ('pair' if channel=='early' else 'no_bit') if case=='clean' else (
                    ('shared' if case=='shared' else 'checked') if channel=='early' else None)
                if expected:
                    saved = prior['jobs'][f'{mode}/{i}/{expected}']
                    check(saved['columns'][2]==v.m.p.coded(outputs['reset']))
                    check(saved['questions']==jobs[key]['questions'])
    return jobs


def capture(root):
    from concurrent.futures import ProcessPoolExecutor
    stamp = pins()
    models = p.build()
    prior = p.c.read('sealed206')
    check(prior['pins']==stamp['model'])
    jobs = {}
    with ProcessPoolExecutor(max_workers=6) as pool:
        for i,part in enumerate(pool.map(unit,enumerate(v.p.archives.m.source(root)))):
            check(not jobs.keys() & part.keys())
            jobs.update(part)
            print('Replayed',i+1,flush=True)
    check(len(jobs)==12*len(v.MODES)*len(CHANNELS)*len(FAULTS)*len(METHODS))
    controls = local(models)
    check(stamp==pins())
    return dict(pins=stamp,jobs=jobs,controls=controls)


if __name__=='__main__':
    save('sealed218b',capture(Path(sys.argv[1])),sys.argv[2:])
