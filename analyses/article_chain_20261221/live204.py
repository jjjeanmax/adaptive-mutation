"""Four ordinary sums on two SQLite catalogues. No intentional pause, no actions."""
from itertools import product
from pathlib import Path
from random import Random
import sys

import predict204 as p
from predict204 import m, HERE, check, digest, save, c, StartGuard, Hint
from live201 import Work, SQL, database, clock
from phase_request_history import Query
from phase_request_series import Intake, Link

SEED = 260204
ROUTE = (0,1,1,1)
MODEL = 'addc4c8cf66b6fcd4c744ed96a0d362f337e9ead1322d82e53421ddcf111cf42'


def pins():
    check(digest(HERE/'model204.json')==MODEL)
    return dict(parent=p.pins(),model=MODEL,script=digest(Path(__file__)))


def design():
    rows = list(product((1,4096),(False,True),range(32)))
    Random(SEED).shuffle(rows)
    return rows


class Local:
    def __init__(self,scope,models,tables):
        self.base = m.live.TaskObserver(scope,models[0],models[1],*models[2],m.p.LIMITS)
        self.guard = StartGuard(tables)

    def estimate(self,w,at,hidden):
        field = (Hint(w.request,w.session,'GET',w.service) if hidden else
                 Intake(Query(w.request,w.session,w.resource,'GET'),w.service))
        ev, = self.guard.begin(at,(field,),complete=True)
        result = m.begin(self.base,w,at,hidden)
        return result.candidate,p.flag(ev),ev.variants(result.candidate)

    def close(self,w,at):
        links = (Link(w.request,w.session),)
        status = {w.request:200}
        check(self.guard.close(links,status,verified=True)
              and self.base.close(links,at,status,verified=True) and self.base.valid)


def invoke(db,w,n,hidden,engine):
    ordered = clock()
    inputs = (w.resource,n)
    start = clock()
    reading = engine.estimate(w,start,hidden) if engine else None
    accounted = clock()
    called = clock()
    count,value = db.execute(SQL,inputs).fetchone()
    used = clock()
    deposited = value+count
    ended = clock()
    if engine:
        engine.close(w,ended)
    return [ordered,start,accounted,called,used,ended,clock()],count,deposited,reading


def trial():
    stamp = pins()
    models = m.engine()
    tables = p.restore(c.read('model204'))
    db = tuple(database(k) for k in range(2))
    records = []
    try:
        for i,(n,hidden,rep) in enumerate(design()):
            scope = (f's{i}',f'task{i}',1)
            engine = Local(scope,models,tables)
            seq = []
            for j,host in enumerate(ROUTE):
                w = Work(*scope,str(i*4+j),host,j)
                arms = [None,None]
                first = (rep+j)%2
                for role in (first,1-first):
                    arms[role] = invoke(db[host],w,n,hidden,engine if role else None)
                seq.append([w,first,*arms])
            records.append(seq)
    finally:
        for d in db:
            d.close()
    check(stamp==pins())
    return dict(pins=stamp,records=records)


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live204.json').exists())
    save('live204',trial(),sys.argv[1:])
