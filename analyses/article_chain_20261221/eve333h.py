"""Crossover with reading dispatched first in each observed arm."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from threading import Barrier, Event
from time import perf_counter_ns as clock
from uuid import uuid4
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from eve333g import Sender, base
from eve333f import ROLES, ARCHIVE, check, encode, digest, expressions, jobs, save


def pins():
    return dict(base.pins(), **{f.name:sha256(base.contents(f)).hexdigest() for f in
                                (Path(__file__),HERE/'PLAN333H.md',HERE/'score333h.py',HERE/'eve333g.py',HERE/'score333f.py')})


def branch(peers,gate,key,fp,first,second,release,expiry):
    gate.wait(timeout=30)
    if first=='source':
        check(release.wait(timeout=30))
    start,sent,received,payload = peers[first].send(key,fp,release if first=='data' else None)
    check(start<=sent<=received)
    forward,done,reply = peers[second].request('run',key,[fp,payload,True if expiry else None],expiry)
    check(reply[:2]==[fp,digest(payload)])
    return [start,sent,received,forward,done]


def attempt(peers, pool, key, program, rows, condition, arm, nonce):
    fp = digest(program)
    payload = {'data':rows,'exercise':None}
    if arm:
        prior = {'active':2, 'missing':None, 'changed':1}[condition]
        payload.update(service=None, source=[prior, arm == 2])
    begin = clock()
    prep = {r:pool.submit(peers[r].request,'prepare',key,[program,item,nonce])
            for r,item in payload.items()}
    for role, f in prep.items():
        check(f.result()[2][:2] == [fp, digest(payload[role])])
    if arm:
        a, b = [prep[r].result()[2][2] for r in ('service','exercise')]
        check(a[0] == b[0] and a[1] != b[1])
    ack = deadline = None
    if arm == 2:
        proposal = prep['source'].result()[2][3]
        sent, confirmed, receipt = peers['exercise'].request('offer', key, proposal)
        check(receipt[:2] == [fp, digest(proposal)])
        ack = [prep['source'].result()[1], sent, confirmed]
        deadline = begin + 10**9
    ready = clock()
    start = []
    gate = Barrier(2+bool(arm), action=lambda: start.append(clock()))
    release = Event()
    data = pool.submit(branch,peers,gate,key,fp,'data','exercise',release,deadline)
    if arm:
        forecast = pool.submit(branch,peers,gate,key,fp,'source','service',release,None)
    gate.wait(timeout=30)
    return [key,begin,ready,start[0],data.result(),forecast.result() if arm else None,ack]


def collect(clients, out):
    check(set(clients) == {'source','service','exercise'})
    out = Path(out)
    check(out.drive.upper() == 'G:' and out.resolve().drive.upper() == 'G:')
    out.mkdir(exist_ok=True)
    check(not any(out.iterdir()))
    check(clients['service'] is clients['exercise'])
    check(len({c.get_transport().get_remote_server_key().asbytes() for c in clients.values()}) == 2)
    nonce = uuid4().hex
    code = pins()
    schedule = [(meta, [[uuid4().hex, arm] for arm in arms]) for meta, arms in jobs()]
    save(out, 'keys.json', schedule)
    with ExitStack() as stack, ThreadPoolExecutor(4) as pool:
        peers = {r:Sender(stack, clients['source' if r=='data' else r], r) for r in ROLES}
        with (out/'timing.jsonl').open('xb') as f:
            for meta, arms in schedule:
                _, _, _, condition, _, p, rows = meta
                for key, arm in arms:
                    result = attempt(peers, pool, key, p, rows, condition, arm, nonce)
                    f.write(encode(result)+b'\n')
                    f.flush()
        for peer in peers.values():
            peer.close(out)
    check(pins() == code)
    seal = dict(code=code, files={f:sha256((out/f).read_bytes()).hexdigest() for f in ARCHIVE})
    save(out, 'seal333h.json', seal)
    return seal
