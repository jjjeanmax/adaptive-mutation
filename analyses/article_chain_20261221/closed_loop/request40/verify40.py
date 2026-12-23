"""Independently replay both answer times against post-answer SQL and bytes."""
from contextlib import closing
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

from launch40 import pins
from policy40 import (AGE, HERE40, MODES, OLD, EXTRA, PHASES, wire, request_plan, decide,
                      complete, consume, natural)
from metrics40 import summary
from policy40 import apply
from verify import attest, audit, check
from adapter import levels
from source_history import at_30e51bf

SEALS = {
    'observed': ('2fc003e161075cc0feb28305530be1a3e481e52ccb5ff1f2290cdd78890dafc3',
                 'af287eafed26498e44c070223006f684459a068d16a82bc087c76f8feb12e0c8'),
    'observed_mtd': ('98901c026fef40318accf250f0125223a8add76d86a3d51ca2a1eafa22020f51',
                     '198afb1a76db68f0edfb9061d5bd550b0bbddb1896506e2ee55bc95fcd94177d')
}


def digest(raw):
    return sha256(raw).hexdigest()


def recorded_sources():
    """Restore observer and local policy bytes for hash comparison, never execution."""
    files = at_30e51bf(pins())
    line = b"and begin < proof['armed'] < plan['start'] <= proof['written']"
    strict = line + b' < first_cut\n'
    raw = files['policy40.py']
    check(raw.count(strict)==1,'policy delta')
    files['policy40.py'] = raw.replace(strict,line+b'\n')
    return files


def read(path, seals, *, pilot=False):
    path = path.resolve()
    manifest = (path/'index.json').read_bytes()
    check(digest(manifest)==seals[1], 'index hash')
    index = json.loads(manifest)
    logs = ('issued.jsonl.gz','reference.jsonl.gz','received.jsonl.gz')
    check(set(index)=={'code.json','schedule.json','result.sqlite',*logs}, 'manifest fields')
    for name,value in index.items():
        check(digest((path/name).read_bytes())==value, name)
    check(index['schedule.json']==seals[0],'schedule hash')
    check({n:digest(r) for n,r in recorded_sources().items()}==json.loads((path/'code.json').read_bytes()),
          'producer mismatch')
    schedule = json.loads((path/'schedule.json').read_bytes())
    check(len(schedule)==len(MODES)*(5 if pilot else 100), 'incomplete schedule')
    for mode in MODES:
        items = [s for s in schedule if s[2]==mode]
        if pilot:
            check(sorted(s[0][0] for s in items)==list(range(1,6)), 'pilot grid')
        else:
            for i in (0,1):
                check(sorted(tuple(s[i]) for s in items)==levels(), 'unbalanced grid')
    with closing(sqlite3.connect((path/'result.sqlite').as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'database')
        def table(query, count):
            rows = db.execute(query).fetchall()
            by_id = {k:v for k,*v in rows}
            check(len(rows)==len(by_id)==count, 'table size')
            return by_id
        orders = table('SELECT id,doc FROM orders', 4*len(schedule))
        offers = table('SELECT ticket,tx,op,sender,redeemed FROM offers', 8*len(schedule))
        products = table('SELECT cell,raw,stamp FROM product', 8*len(schedule))
    streams = []
    for name in logs:
        with gzip.open(path/name,'rb') as f:
            streams.append([json.loads(line) for line in f])
    return list(zip(schedule,*streams,strict=True)), (orders,offers,products)


def original_fault(mode):
    if mode in ('shared_grant','silent_pair',*EXTRA[:4]):
        return 'wrong_order'
    return 'clean' if mode=='bad_check' else mode


def handle_fault(mode):
    if mode=='silent_pair':
        return 'no_handle'
    if mode in EXTRA[:4]:
        return 'shared_grant'
    return 'clean' if mode=='bad_check' else mode


def witness(msg,ref,tables,end):
    orders,_,products = tables
    w = ref['witness']
    cells, claimed = w['cells'], w['orders']
    check(len(cells)==len(set(cells.values()))==4 and len(claimed)==2, 'reservations')
    by_worker = dict(ref['writers'])
    check(len(by_worker)==len(ref['writers'])==4 and set(by_worker.values())==set(cells.values())
          and w['orderer'] not in by_worker, 'distinct worker roster')
    records = {r['ticket']:r for r in w['records']}
    check(len(records)==len(w['records'])==4 and {r['writer'] for r in records.values()}==set(by_worker),
          'worker count')
    stamps = {r['ticket']:r['stamp'] for r in ref['records']['descriptor']}
    replies = {r['ticket']:r for r in ref['replies']}
    check(set(stamps)==set(replies)==set(records), 'worker receipts')
    for row in msg['frame']['rows']:
        key = row['key']
        tx = key[3]
        grant = json.loads(orders[tx][0])
        entry = claimed[tx]
        pair = [cells[o] for o in entry['objects']]
        check(key==entry['key']==grant['key'] and len(pair)==2 and set(pair)==set(grant['cells'])
              and pair[0]==grant['assigned'], 'wrong primary assignment')
        check(grant['signed'] <= w['armed'] < row['service']['started'], 'registration time')
        for ticket in row['service']['tickets']:
            fact = records[ticket]
            cell = cells[fact['actual']]
            check(cell in pair and cell==by_worker[fact['writer']] and replies[ticket]['key']==fact['key']
                  and stamps[ticket]==fact['written'] and w['armed'] < fact['written'] < msg['tick'],
                  'wrong worker association')
            raw,stamp = products[cell]
            check(stamp > end and raw[:20]==ticket, 'post-response ticket')
    return records


def verify_exchange(mode,msg,ref,receipt,rows,tables):
    first = receipt['applied']
    begin = msg['begin']
    final = msg['final']
    ack = receipt['final']
    tick,issue,recv,end = final['tick'],final['issued'],ack['received'],ack['applied']
    check(first < tick <= issue <= recv <= end, 'final timestamps')
    check(digest(wire(final))==ack['sha'], 'delivery digest')
    frame = msg['frame']
    attest(handle_fault(mode),frame,ref,tables[0],tables[2])
    records = witness(msg,ref,tables,end)
    w = ref['witness']
    plans = request_plan(frame,msg['results'])
    prev = first
    stopped = False
    check(len(plans)==len(final['events'])==len(ack['answers'])==2, 'two final answers')
    for p,event in zip(plans,final['events']):
        if event is None:
            check(not p['ask'] or tick>=begin+AGE, 'unaccounted request')
            stopped |= p['ask']
            continue
        check(not stopped, 'sent a request after the deadline blocked a previous one')
        posted,arrival,reply = event
        check(p['ask'] and natural(posted) and natural(arrival) and prev < posted <= arrival < tick
              and posted < begin+AGE, 'query order')
        prev = arrival
        if mode=='missing_check':
            check(reply is None,'unregistered loss')
            continue
        key = p['key']
        target = records[p['ticket']]
        transmitted = list(key)
        order = w['orders'][key[3]]['objects']
        if mode=='foreign_check':
            transmitted, = [other['key'] for other in plans if other['key']!=key]
        if mode=='old_check':
            transmitted[-1] = str(int(key[-1])-1)
        if mode in ('common_fault','bad_check'):
            order = order[::-1]
        check(natural(reply['handled']) and posted <= reply['handled'] <= arrival,'service clock')
        correct = dict(key=transmitted,ticket=p['ticket'],armed=w['armed'],objects=order,
                       written=target['written'],actual=target['actual'],handled=reply['handled'])
        check(wire(correct)==wire(reply), 'changed evidence')
    expected = complete(plans, final['events'], begin, msg['tick'], tick)
    check(wire(expected)==wire(final['results']), 'final replay')
    for i,(r,plan,event) in enumerate(zip(rows,plans,final['events'],strict=True)):
        check(r['key']==plan['key'] and r['key']==expected[i]['key'],'order')
        proof = consume(final,r['key'],begin,recv)
        check(ack['answers'][i]==proof, 'consumer mismatch')
        r.update(query=plan['ask'],sent_query=event is not None,code=plan['code'],
                 latency=event[1]-event[0] if event else None,
                 initial_issue=r['issue'],initial_receipt=r['receipt'],initial_age=r['age'],
                 issue=issue-begin,receipt=recv-begin,age=end-begin)
        for stage,initial,stamp in (('sent',r['initial_issue'],issue),
                                    ('received',r['initial_receipt'],recv),
                                    ('applied',r['initial_age'],end)):
            before = initial < AGE
            r[stage] = dict(direct=r[stage]['direct'] if before else list(PHASES),
                            blind=r[stage]['blind'] if before else list(PHASES),
                            confirmed=consume(final,r['key'],begin,stamp))


def replay(sessions,tables):
    rows = audit(sessions,tables,observer=decide,consumer=apply,projection=original_fault)
    pos = 0
    for spec,msgs,refs,receipts in sessions:
        for msg,ref,ack in zip(msgs,refs,receipts,strict=True):
            verify_exchange(spec[2],msg,ref,ack,rows[pos:pos+2],tables)
            pos += 2
    check(pos==len(rows),'count')
    return rows


def load(node):
    return replay(*read(HERE40/node, SEALS[node]))


if __name__=='__main__':
    check(set(SEALS)=={'observed','observed_mtd'},'both nodes required')
    for node in SEALS:
        report = summary(load(node))
        for group,g in report.items():
            print(node,group,g['queries']['sent'],g['timing']['latency'])
            for rule in ('direct','blind','confirmed'):
                print(rule,g[rule]['applied']['counts']['total'],g[rule]['transitions']['changes'],
                      g[rule]['passed'])
