"""Disposable local service. Only synthetic pages and opaque coordinates enter via stdin."""
from contextlib import closing
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4


UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
CLOCK = time.perf_counter_ns if sys.platform == 'win32' else time.monotonic_ns
IDENTITY = ('index','slot','session','task','version','operation','part')
FIELDS = {*IDENTITY,'nonce','data'}
FILE = bytes(range(192))
TOTAL = 256 * 4 * 3


def require(ok):
    if not ok:
        raise ValueError('invalid synthetic service exchange')


def unique_fields(pairs):
    row = dict(pairs)
    require(len(row)==len(pairs))
    return row


def encode(row):
    return (json.dumps(row,separators=(',',':'))+'\n').encode('ascii')


def sync(stream):
    stream.flush()
    os.fsync(stream.fileno())


def assign():
    patterns = list(product(('items','access','channel','content'),repeat=4))
    variants = ['lookup','storage'] * 128
    rng = secrets.SystemRandom()
    rng.shuffle(patterns)
    rng.shuffle(variants)
    plan = [[variants.pop() if x=='content' else x for x in pattern] for pattern in patterns]
    require(not variants)
    path = Path('service_plan.jsonl')
    with path.open('xb') as f:
        for i,modes in enumerate(plan):
            f.write(encode(dict(index=i,mode=modes)))
        sync(f)
    pin = sha256(path.read_bytes()).hexdigest()
    sys.stdout.buffer.write(encode(dict(service_sha256=pin)))
    sys.stdout.buffer.flush()
    return plan,pin


def reserve(used,value):
    require(type(value) is str and UUID4.fullmatch(value) and value not in used)
    used.add(value)
    return value


def requests(used):
    count = 0
    while raw := sys.stdin.buffer.readline(1025):
        require(count<TOTAL and len(raw)<=1024 and raw.endswith(b'\n'))
        row = json.loads(raw.decode('ascii'),object_pairs_hook=unique_fields)
        require(type(row) is dict and row.keys()==FIELDS)
        index,pos = divmod(count,12)
        version, part, slot = 1+pos//6, 1+(pos%6)//2, (pos//6)*2+pos%2
        require(all(type(row[k]) is int for k in ('index','slot','version','part'))
                and (row['index'],row['slot'],row['version'],row['part'])==(index,slot,version,part)
                and row['data']==FILE[64*(part-1):64*part].hex())
        reserve(used,row['nonce'])
        if pos==0:
            session = reserve(used,row['session'])
            tasks,operations = [],[]
        if pos<2:
            tasks.append(reserve(used,row['task']))
        if part==1:
            operations.append(reserve(used,row['operation']))
        require(row['session']==session and row['task']==tasks[slot%2] and row['operation']==operations[slot])
        count += 1
        yield count,row
    require(count==TOTAL)


SCHEMA = """
CREATE TABLE catalogue(name TEXT PRIMARY KEY);
INSERT INTO catalogue VALUES ('entry-a'), ('entry-b');
CREATE TABLE permissions(suffix TEXT PRIMARY KEY, allowed INTEGER NOT NULL);
CREATE TABLE directory(key BLOB PRIMARY KEY, entry TEXT UNIQUE NOT NULL);
CREATE TABLE sessions(
 operation TEXT PRIMARY KEY, idx INTEGER, slot INTEGER, session TEXT, task TEXT, version INTEGER,
 request TEXT NOT NULL, result TEXT NOT NULL, UNIQUE(idx,slot), UNIQUE(session,task,version)
);
CREATE TABLE channels(channel TEXT PRIMARY KEY, operation TEXT UNIQUE REFERENCES sessions(operation));
CREATE TABLE pages(
 seq INTEGER PRIMARY KEY, operation TEXT REFERENCES sessions(operation), part INTEGER,
 data BLOB NOT NULL CHECK(length(data)=64), UNIQUE(operation,part)
);
CREATE TABLE queries(seq INTEGER PRIMARY KEY REFERENCES pages(seq), operand BLOB, hit TEXT REFERENCES directory(entry));
CREATE TABLE writes(seq INTEGER PRIMARY KEY REFERENCES pages(seq), body BLOB, object_id TEXT UNIQUE);
"""


def begin(db,row,mode,used):
    op = row['operation']
    field = 'content' if mode in ('lookup','storage') else mode
    common = dict(id=op,src='rim' if field=='items' else 'inside',
                  dst='source' if field=='content' else 'store',channel=None)
    items = access = None
    if field=='items':
        items = [name for name, in db.execute('SELECT name FROM catalogue ORDER BY name')]
    elif field=='access':
        access = bool(db.execute('SELECT allowed FROM permissions WHERE suffix=?',(op[-1],)).fetchone()[0])
    elif field=='channel':
        common['channel'] = reserve(used,uuid4().hex)
    else:
        require(field=='content')
        items = ['file']
    request = dict(common,fields=[field])
    result = dict(common,items=items,access=access)
    db.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)',
               (op,*(row[k] for k in IDENTITY[:5]),json.dumps(request),json.dumps(result)))
    if field=='channel':
        db.execute('INSERT INTO channels VALUES (?,?)',(common['channel'],op))


def commit(db,seq,row,mode,used):
    with db:
        if row['part']==1:
            begin(db,row,mode,used)
        db.execute('INSERT INTO pages VALUES (?,?,?,?)',
                   (seq,row['operation'],row['part'],bytes.fromhex(row['data'])))
        if mode=='lookup':
            cursor = db.execute('INSERT INTO queries SELECT seq, substr(data,1,4), entry '
                                'FROM pages JOIN directory ON key=substr(data,1,4) WHERE seq=?',(seq,))
            require(cursor.rowcount==1)
        elif mode=='storage':
            db.execute('INSERT INTO writes SELECT seq, substr(data,13,4), ? FROM pages WHERE seq=?',
                       (reserve(used,uuid4().hex),seq))


def snapshot(db,seq):
    """Reconstruct a page from the service state without consulting the hidden selection."""
    row = db.execute(
        'SELECT s.idx,s.slot,s.session,s.task,s.version,s.operation,p.part,p.data,s.request,s.result,'
        'c.channel,q.operand,q.hit,d.entry,w.body,w.object_id '
        'FROM pages p JOIN sessions s ON p.operation=s.operation '
        'LEFT JOIN channels c ON c.operation=s.operation LEFT JOIN queries q ON q.seq=p.seq '
        'LEFT JOIN directory d ON d.key=q.operand LEFT JOIN writes w ON w.seq=p.seq WHERE p.seq=?',
        (seq,)).fetchone()
    require(row is not None)
    data,request,result,channel,query,hit,entry,body,oid = row[7:]
    request,result = json.loads(request),json.loads(result)
    require(request['channel']==result['channel']==channel and request['id']==result['id']==row[5])
    if request['fields']==['content']:
        require((query is None)!=(body is None))
        if query is not None:
            require(query==data[:4] and hit==entry and hit is not None and oid is None)
        else:
            require(body==data[12:16] and oid is not None and hit is None)
    else:
        require(query is body is hit is oid is None)
    return dict(zip(IDENTITY,row[:7]),seq=seq,request=request,result=result,
                query_key=query.hex() if query else None,matches=[hit] if hit else None,
                stored_bytes=body.hex() if body else None,object_id=oid,fragment=(body or data[:4]).hex())


def evidence(live,checked):
    require(live==checked)
    if live['request']['fields']!=['content']:
        return None,None
    def digest(value):
        return sha256(bytes.fromhex(value)).hexdigest() if value else None
    use = dict(query_digest=digest(live['query_key']),matches=live['matches'],
               stored_digest=digest(live['stored_bytes']),object_id=live['object_id'])
    audit = dict(input_digest=digest(checked['query_key'] or checked['stored_bytes']),
                 found_ids=checked['matches'],write_id=checked['object_id'])
    return use,audit


def read_only(path):
    db = sqlite3.connect(path.resolve(strict=True).as_uri()+'?mode=ro',uri=True,isolation_level=None)
    db.execute('PRAGMA query_only=ON')
    return db


def serve():
    os.umask(0o077)
    for name in ('service_plan.jsonl','journal.jsonl','service_final.jsonl'):
        require(not os.path.lexists(name))
    used,previous = set(),-1
    expected = sha256()
    with TemporaryDirectory(prefix='synthetic-service-') as folder:
        path = Path(folder)/'service.sqlite3'
        with closing(sqlite3.connect(str(path))) as db, Path('journal.jsonl').open('xb') as out:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('PRAGMA foreign_keys=ON')
            db.executescript(SCHEMA)
            with db:
                db.executemany('INSERT INTO permissions VALUES (?,?)',[(format(i,'x'),i%2==0) for i in range(16)])
                db.executemany('INSERT INTO directory VALUES (?,?)',
                               [(FILE[i:i+4],reserve(used,uuid4().hex)) for i in range(0,192,64)])
            plan,pin = assign()
            with closing(read_only(path)) as auditor:
                for seq,row in requests(used):
                    commit(db,seq,row,plan[row['index']][row['slot']],used)
                    live = snapshot(db,seq)
                    require(all(live[k]==row[k] for k in IDENTITY))
                    use,audit = evidence(live,snapshot(auditor,seq))
                    expected.update(encode(live))
                    stamp = CLOCK()
                    require(stamp>previous)
                    previous = stamp
                    reply = {k:live[k] for k in (*IDENTITY,'seq','request','result','fragment')}
                    packet = encode(dict(reply,nonce=row['nonce'],local_ns=stamp,use=use,audit=audit))
                    out.write(packet)
                    out.flush()
                    sys.stdout.buffer.write(packet)
                    sys.stdout.buffer.flush()
            sync(out)
        require(sha256(Path('service_plan.jsonl').read_bytes()).hexdigest()==pin)
        with closing(read_only(path)) as verifier:
            require(verifier.execute('SELECT COUNT(*) FROM pages').fetchone()==(TOTAL,))
            payload = b''.join(encode(snapshot(verifier,i)) for i in range(1,TOTAL+1))
        require(sha256(payload).digest()==expected.digest())
        with Path('service_final.jsonl').open('xb') as out:
            out.write(payload)
            sync(out)


if __name__=='__main__':
    if len(sys.argv)!=1:
        raise SystemExit(2)
    try:
        serve()
    except (ValueError,OSError,sqlite3.Error,RecursionError):
        raise SystemExit(1) from None
