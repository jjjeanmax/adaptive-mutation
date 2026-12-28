"""One local consumer. Seal decision and timing data before scoring the arithmetic."""
from base64 import b64encode,b64decode
from pathlib import Path
import struct
import sys
import zlib
from time import perf_counter_ns as now

import cases258c as job
from cases258c import a, HERE, check, WIDTH
from capture258 import verify_or_write
from phase_request_linear_use import (Manifest, Observation, Snapshot, inspect_use,
                                      MAX_AGE)

DEST = HERE/'records258c.json'
FAULTS = ('no_order','no_groups','no_program','at_cut','stale','neighbour','silent')
FORMAT = struct.Struct('<5QIB'+'bbB'*(1+len(FAULTS)))
SUM = (1,)*WIDTH


def pins():
    paths = (Path(__file__),Path(job.__file__),HERE/'PLAN258C.md',HERE/'control258.py',
             HERE/'control258.json',a.LAB/'phase_request_linear_use.py',
             a.LAB/'phase_request_information.py',job.p.f.MODEL)
    return {f.name:a.c.digest(f) for f in paths}


def declaration(groups,order,action):
    if action==1:
        return tuple(3 if g==1 else -1 for g in groups)
    if action==2:
        i,j = order[:2]
        return tuple(3 if k==i else -1 if k==j else 1 for k in range(WIDTH))
    return SUM


def altered(frame,cut):
    for name in ('order','groups','program'):
        yield frame._replace(**{name:None})
    doc = frame.program
    obs = doc.observation
    yield frame._replace(program=doc._replace(observation=obs._replace(received=cut)))
    yield frame._replace(revisions=(1,1,2))
    other = list(frame.key)
    other[1] = 3-other[1]
    yield frame._replace(program=doc._replace(observation=obs._replace(key=tuple(other))))
    # The local version is unchanged while the materialized formula differs.
    yield frame._replace(program=doc._replace(observation=obs._replace(data=SUM)))


def execute(key,prior,groups,source,order,action):
    run = job.prepare(order,action)
    start = now()
    docs = []
    for role,content in zip(('order','groups','program'),
                            (SUM,groups,declaration(groups,order,action)),strict=True):
        when = now()
        record = Observation(key,when,now(),start+MAX_AGE,content)
        docs.append(Manifest(role,1,record))
    frame = Snapshot(key,(1,1,1),*docs)
    available = max(doc.observation.received for doc in docs)
    cut = now()
    result = inspect_use(frame,start,cut,prior)
    issued = now()
    # Inline consumption on one thread. Never wait for a later message.
    snapshot = result[:3]
    accepted = now()
    applied = now()
    value = run(source)
    finish = now()
    faults = tuple(inspect_use(f,start,cut,prior)[:3] for f in altered(frame,cut))
    # Equal timestamps in the real measurement are retained for the verifier.
    yield_data = (available-start,cut-start,issued-start,accepted-start,applied-start)
    return FORMAT.pack(*yield_data,value,prior,*snapshot,*(x for row in faults for x in row)), finish-start


def unpack(info):
    raw = zlib.decompress(b64decode(info['packed'],validate=True))
    check(a.pin(raw)==info['raw_sha256'] and len(raw)==info['n']*(FORMAT.size+8))
    for j in range(0,len(raw),FORMAT.size+8):
        row = FORMAT.unpack_from(raw,j)
        check(1<=row[6]<=63)
        end = struct.unpack_from('<Q',raw,j+FORMAT.size)[0]
        yield row[:5]+(end,),row[5],row[6],tuple(zip(*[iter(row[7:])]*3,strict=True))


def collect():
    metadata = pins()
    raw = bytearray()
    for key,prior,groups,source,order,variants in job.cases():
        for action in variants:
            row,duration = execute(key,prior,groups,source,order,action)
            raw.extend(row)
            raw.extend(struct.pack('<Q',duration))
    info = dict(pins=metadata,packed=b64encode(zlib.compress(raw,9)).decode('ascii'),
                raw_sha256=a.pin(raw),n=14532,faults=list(FAULTS),
                corporate=None,archive_delivery=None)
    check(sum(1 for _ in unpack(info))==info['n'] and metadata==pins())
    return info


if __name__ == '__main__':
    check(sys.argv[1:]==['--write'])
    print(verify_or_write(DEST,collect(),True))
