"""Streaming passive replay. No phase references or precomputed releases."""
import heapq
from pathlib import Path
import sys
from typing import NamedTuple
import predict204c as v
from predict204c import c, HERE, LAB, check, digest, save, Completed, clock, UNIT
from phase_request_streaming import PhaseStream

CASES = (*v.CASES,'no_bit','wrong_bit','no_code')
CODE = ('phase_request_streaming','phase_request_isolated','phase_request_idle_history',
        'phase_request_service_history','phase_request_read_start','phase_request_prefix',
        'phase_request_service_agreement','phase_request_status_pair','phase_request_prior_prefix')


def pins():
    paths = (HERE/'PLAN206.md',Path(__file__),*(LAB/(x+'.py') for x in CODE))
    return dict(parent=v.pins(),archive=v.p.archives.m.PUBLIC_SHA,
                **{x.name:digest(x) for x in paths})


def build():
    table,prefix,weights = v.m.engine()
    return table,prefix,v.p.restore(c.read('model204')),*weights,v.m.p.LIMITS


def source(rec):
    raw = v.p.archives.m.incoming(rec)
    groups = c.r.batches(raw)
    instants = [clock(e['received_s']) for e in rec['events'] if e['source']=='http'
                and e['target']!='peer' and e['received_s']<24]
    check(len(raw)==len(instants) and instants==sorted(instants))
    return raw,groups,instants,v.prev.records(rec)


class Delivery(NamedTuple):
    arrived: int
    pos: int
    event: Completed


class Feed:
    """Deliver bound completions in arrival order, only after the referenced calls."""
    def __init__(self, models, lost, case):
        check(case in CASES)
        self.stream = PhaseStream(v.m.p.SCOPE,*models)
        self.lost = lost
        self.case = case
        self.queue = []
        self.questions = 0

    def send_earlier(self,observed):
        while self.queue and self.queue[0].arrived<observed:
            self.stream.receipt(heapq.heappop(self.queue).event,verified=True)

    def estimate(self,tick,observed,batch):
        self.send_earlier(observed)
        fields = tuple(v.p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if self.lost[j] else x for j,x,_ in batch)
        choices = self.stream.begin(tick,observed,fields,complete=True)
        replies = {}
        for (_,x,_),choice in zip(batch,choices,strict=True):
            q = choice.question
            if q:
                self.questions += 1
                if self.case!='no_bit':
                    yes = (x.query.resource in q.members)^(self.case=='wrong_bit')
                    replies[q.hint.request] = v.m.p.Answer(q,yes,tick+1)
        result = self.stream.issue(tick+2,replies,trusted=True)
        check(self.stream.valid)
        return tuple((e.original,v.p.flag(e.support),e.phases) for e in result)

    def finish(self,tick,batch,raw,receipts):
        codes = {}
        for j,x,link in batch:
            rid = x.query.request
            code = raw[j][2][1]
            record = receipts.get(rid)
            if self.lost[j] and self.case in ('checked','shared'):
                code = 401 if code==200 else 200
                if self.case=='shared' and record:
                    record = record._replace(code=code)
            if record and self.case=='wait1':
                record = record._replace(arrived=record.arrived+1_000_000*UNIT)
            if self.case!='no_code':
                codes[rid] = code
            if record:
                heapq.heappush(self.queue,Delivery(record.arrived,j,record))
        check(self.stream.close(tuple(link for _,_,link in batch),tick+4,codes,verified=True))
        check(self.stream.valid)


def replay(models,data,lost,case):
    raw,groups,stamps,receipts = data
    feed = Feed(models,lost,case)
    out = []
    for at,batch in groups:
        t = at+10
        instant = stamps[batch[0][0]]
        check(all(stamps[j]==instant for j,_,_ in batch))
        out.extend(feed.estimate(t,instant,batch))
        feed.finish(t,batch,raw,receipts)
    return dict(columns=[v.m.p.coded(x) for x in zip(*out,strict=True)],
                questions=feed.questions,counts=feed.stream.counts)


def freeze(root):
    stamp = pins()
    models = build()
    jobs = {}
    for i,rec in enumerate(v.p.archives.m.source(root)):
        data = source(rec)
        for mode in v.MODES:
            lost = tuple(v.p.archives.m.losses(len(data[0]),mode,i))
            for case in CASES:
                jobs[f'{mode}/{i}/{case}'] = replay(models,data,lost,case)
        print(i+1,flush=True)
    check(len(jobs)==168 and pins()==stamp)
    return dict(pins=stamp,jobs=jobs)


if __name__=='__main__':
    save('sealed206',freeze(Path(sys.argv[1])),sys.argv[2:])
