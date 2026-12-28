"""Local two-process readback on strictly earlier metadata. No repository changes."""
from bisect import bisect_left
import json
from multiprocessing import get_context
from time import perf_counter_ns as clock
import sys
import cline296
from predict296c import HERE, Path, check, sha, stream, ms, OUT, pins
import phase_release_freshness as reader

OBS = HERE/'observations296d.json'
CLINE = HERE/'cline296.json'
REF = 'refs/heads/main'
# Cache delivery, second reader's delivery. A silent final loss is per query.
PATHS = (('now','now'), ('lag','now'), ('last','now'), ('lag','lag'),
         ('last','last'), ('last','off'))
CODES = {v: v.value[0] for v in reader.Context}
LIMIT = 250_000_000


def sources():
    ops,_,changes,docs,reg = stream()
    source = [(ms(u['at']),u['before'],u['after'],docs.get(u['after'],{})) for u in changes]
    history = {name:[(name,v,ms(t)) for v,t in row.items() if t] for name,row in reg.items()}
    yield 'TanStack/router',ops,source,history
    data = json.loads(CLINE.read_bytes())
    name = data['package']
    check(data['ref']==REF)
    ops = sorted((ms(t),name,v) for v,t in data['npm'].items())
    source = [(ms(u['timestamp']),u['before'],u['after'],
               {name:data['cli/package.json'].get(u['after'])}) for u in data['activity']]
    yield 'cline/cline',ops,source,{name:[(n,v,t) for t,n,v in ops]}


def fingerprint():
    return pins() | {f.name:sha(f) for f in (Path(__file__),Path(reader.__file__),
                     HERE/'PLAN296D.md',OUT,CLINE,HERE/'cline296.py')}


def length(stamps, cut, channel):
    if channel=='off':
        return 0
    return max(0,bisect_left(stamps,cut-(30000 if channel=='lag' else 0))-int(channel=='last'))


def worker(conn):
    # The feed is incremental. Only the reader process receives its current documents.
    view = None
    while True:
        action, data = conn.recv()
        if action=='stop':
            break
        if action=='begin':
            view = reader.Reader(data,REF)
            conn.send('ready')
        elif action=='feed':
            view.advance(data)
            conn.send('loaded')
        elif action=='lookup':
            conn.send(view.lookup(data))
        else:
            raise ValueError('bad request')
    conn.close()


def exchange(conn,kind,data):
    conn.send((kind,data))
    if not conn.poll(5):
        raise TimeoutError('no local reader response within safety limit')
    return conn.recv()


def run(conn):
    records = {}
    serial = 0
    for repo,ops,events,history in sources():
        stamps = [e[0] for e in events]
        groups = records[repo] = {}
        for local,path in PATHS:
            check(exchange(conn,'begin',repo)=='ready')
            rows = groups[local+'-'+path] = []
            cursor = 0
            for cut,name,proposed in ops:
                serial += 1
                end = length(stamps,cut,path)
                check(end>=cursor and cut not in stamps)
                if end>cursor:
                    check(exchange(conn,'feed',events[cursor:end])=='loaded')
                    cursor = end
                index = length(stamps,cut,local)
                cached = (stamps[index-1],events[index-1][2]) if index else None
                prior = [e for e in history[name] if e[2]<cut]
                start = clock()
                query = reader.Request(serial,repo,REF,name,cut)
                reply = exchange(conn,'lookup',query)
                received = clock()-start
                answer = reader.assess(query,reply,proposed,cached,prior)
                done = clock()-start
                answer = reader.on_time(answer,done,LIMIT)
                key = None if reply is None else stamps.index(reply.at)
                rows.append([serial,key,received,done,CODES[answer.conserved],CODES[answer.refreshed]])
    return records


def measure():
    ctx = get_context('spawn')
    parent,child = ctx.Pipe()
    actor = ctx.Process(target=worker,args=(child,))
    actor.start()
    child.close()
    try:
        records = run(parent)
    finally:
        if actor.is_alive():
            parent.send(('stop',None))
        parent.close()
        actor.join(5)
        if actor.is_alive():
            actor.terminate()
            actor.join()
    check(actor.exitcode==0)
    return dict(pins=fingerprint(),limit_ns=LIMIT,rows=records)


def expected_rows(label,local):
    if label=='TanStack/router':
        rows = json.loads(OUT.read_bytes())['rows']
        return [r[0][0] for r in rows[{'last':'branch','lag':'30000/0','now':'0/0'}[local]]]
    return [s[0] for s in cline296.replay(json.loads(CLINE.read_bytes()),
             30000 if local=='lag' else 0,0,'last' if local=='last' else None)]


def verify(record):
    check(set(record)=={'pins','limit_ns','rows'} and record['pins']==fingerprint()
          and record['limit_ns']==LIMIT and set(record['rows'])=={'TanStack/router','cline/cline'})
    serial = 0
    for repo,ops,events,history in sources():
        groups = record['rows'][repo]
        check(set(groups)=={a+'-'+b for a,b in PATHS})
        for local,path in PATHS:
            rows = groups[local+'-'+path]
            check(len(rows)==len(ops))
            raw = expected_rows(repo,local)
            reference = expected_rows(repo,'now')
            for (cut,name,ver),(n,k,arrival,done,guarded,readback) in zip(ops,rows):
                serial += 1
                check(n==serial and 0<=arrival<=done and type(done) is int)
                def head(channel):
                    if channel=='off':
                        return None
                    indices = [i for i,e in enumerate(events) if e[0]+(30000 if channel=='lag' else 0)<cut]
                    return indices[-2 if channel=='last' else -1]
                j = head(path)
                check(k==j)
                want = 'u'
                if j is not None and done<=LIMIT:
                    declared = events[j][3][name]
                    prior = any(v==declared and t<cut for _,v,t in history[name])
                    if declared==ver and not prior:
                        want = 'd'
                    elif declared!=ver and prior:
                        want = 'c'
                check(readback==want and guarded==(want if head(local)==j else 'u'))
            def counts(values):
                return '/'.join(str(values.count(c)) for c in 'dcu')
            durations = sorted(r[3] for r in rows)
            print(repo,local,path,counts(raw),counts([r[4] for r in rows]),
                  counts([r[5] for r in rows]),'changed vs full',sum(r[5]!=a for r,a in zip(rows,reference)),
                  'within',sum(t<=LIMIT for t in durations),'max ns',max(durations))
    check(serial==1026)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--measure']))
    if sys.argv[1:]:
        check(not OBS.exists())
        record = measure()
        with OBS.open('x',encoding='utf8',newline='\n') as f:
            json.dump(record,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    verify(json.loads(OBS.read_bytes()))
    print(sha(OBS))
