"""Audit original grants, both filled cells, measurement paths and timing."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
import json
import sqlite3
from statistics import median

from adapter import AGE, BASE, CONDITIONS, PHASES, RULES, SOURCES, apply, decide, levels, wire
from transfer import pins
from source_history import at_49f0589


SEALS = {
    'observed': ('0dfc98880a165f018eeffaa1ea91c44600d6d77aab50da442dc941a99acead19',
                 'd031a0dab2e599c0dbfe6715c354006db74db30af1fbd6f666b1d109a1d3af73'),
    'observed_mtd': ('a637807d5c2698c376d9042c79d1063cca6d4bca69ec4de2ee179072151ef5b0',
                     '3c533cc0149dd2ebc49d1a76e45dcff5027b272aecae308cf3066f7201e18e9a')
}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def digest(x):
    return sha256(x).hexdigest()


def read(node, *, base=BASE, seals=SEALS, sources_for_run=pins, modes=CONDITIONS):
    root = base/node
    schedule_sha, manifest_sha = seals[node]
    manifest = (root/'index.json').read_bytes()
    check(digest(manifest)==manifest_sha, 'manifest')
    index = json.loads(manifest)
    check(schedule_sha==index['schedule.json'], 'schedule hash')
    for f,sha in index.items():
        check(digest((root/f).read_bytes())==sha, f)
    sources = json.loads((root/'code.json').read_bytes())
    current = at_49f0589(sources_for_run())
    for f,sha in sources.items():
        check(f in current and digest(current[f])==sha, 'producer '+f)
    schedule = json.loads((root/'schedule.json').read_bytes())
    check(len(schedule)==100*len(modes), 'design')
    for mode in modes:
        for i in (0,1):
            check(sorted(tuple(s[i]) for s in schedule if s[2]==mode)==levels(), 'plan')
    with closing(sqlite3.connect((root/'result.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)], 'db')
        def table(query, count):
            rows = db.execute(query).fetchall()
            by_id = {k:v for k,*v in rows}
            check(len(rows)==len(by_id)==count, 'table count')
            return by_id
        orders = table('SELECT id,doc FROM orders', 4*len(schedule))
        offers = table('SELECT ticket,tx,op,sender,redeemed FROM offers', 8*len(schedule))
        products = table('SELECT cell,raw,stamp FROM product', 8*len(schedule))
    logs = [[json.loads(r) for r in (root/(f+'.jsonl')).read_bytes().splitlines()]
            for f in ('issued','reference','received')]
    return list(zip(schedule,*logs,strict=True)), (orders, offers, products)


def unique(seen, strings):
    for x in strings:
        check(isinstance(x,str) and len(x)==20 and x not in seen, 'identifier reused')
        seen.add(x)


def intended(op,tx):
    return (None, ['alpha'],[True],['match','alpha'],['peer',tx,'store'],['copy','record'])[op]


def projections(records, frame, mode, flip):
    for name in SOURCES:
        sent = frame[name]
        gap = dict(lost_d='dispatch',lost_f='descriptor',lost_h='header').get(mode)
        if gap==name:
            check(sent is None, 'loss')
            continue
        incorrect = dict(wrong_d=['dispatch'], wrong_f=['descriptor'], wrong_h=['header'],
                         registry=['dispatch','descriptor'], all_maps=SOURCES).get(mode,())
        expected = [dict(r,cell=flip[r['cell']]) if name in incorrect else r for r in records[name]]
        check(sorted(map(wire,sent))==sorted(map(wire,expected)), 'projection')


def validate_version(tables, seen, plan, v, issu, ref, ack, observer, consumer, projection):
    orders, offers, products = tables
    begin,tick,issued = issu['begin'],issu['tick'],issu['issued']
    frame = issu['frame']
    received,checked,applied = (ack[k] for k in ('received','checked','applied'))
    check(begin < tick <= issued <= received <= checked <= applied,'clock')
    packet = {k:issu[k] for k in ('tick','results','issued')}
    check(digest(wire(packet))==ack['sha'], 'delivery')
    check(wire(observer(frame,begin,tick))==wire(packet['results']), 'observer')
    check(len(frame['rows'])==len(ack['answers'])==2, 'two tasks')
    replies = {r['ticket']:r for r in ref['replies']}
    check(len(replies)==len(ref['replies'])==4, 'four commands')
    records = ref['records']
    check(set(records)==set(SOURCES), 'record types')
    by_cell = {}
    for src in SOURCES:
        by_cell[src] = {r['cell']:r for r in records[src]}
        check(len(by_cell[src])==len(records[src])==4, 'four objects')
    flip = {}
    stamps = []
    results = []
    for pos,row in enumerate(frame['rows']):
        key,service,order = row['key'],row['service'],row['order']
        tx = key[3]
        check(len(key)==5 and key[4]==str(v+1) and key==service['key'], 'key')
        grant = json.loads(orders[tx][0])
        cells = grant['cells']
        check(len(cells)==2 and grant['assigned'] in cells and grant['key']==key, 'grant')
        unique(seen,cells)
        flip[cells[0]],flip[cells[1]] = cells[::-1]
        assigned = grant['assigned']
        projected = flip[assigned] if projection(plan[2])=='wrong_order' else assigned
        check(wire(order)==wire(dict(grant,assigned=projected,seen=order['seen'])) and
              begin < grant['signed'] <= order['seen'] < service['started'] <= service['seen'] < tick,
              'owner projection')
        selected = service['selected']
        check(selected in service['tickets'] and len(service['tickets'])==2, 'command selection')
        destinations = {}
        for cell in cells:
            raw,stamp = products[cell]
            stamps.append(stamp)
            check(stamp > applied and len(raw.encode('ascii'))==160, 'independent readback')
            ticket = raw[:20]
            check(ticket in service['tickets'] and ticket in replies, 'read ticket')
            request,kind,actor,started = offers[ticket]
            check(type(started) is int and type(kind) is int and 1 <= kind <= 5, 'unused command')
            unique(seen,[ticket,request,actor])
            reply = replies[ticket]
            product = intended(kind,request)
            check(raw.encode()==(ticket.encode()+wire([request,product])).ljust(160,b' '), 'bytes')
            check(reply['key']==key[:3]+[request,key[4]] and
                  wire(reply['work']['product'])==wire(product) and
                  order['seen'] < started == reply['started'] <= service['seen'], 'redemption')
            d,f,h = [by_cell[s][cell] for s in SOURCES]
            check(all(r['ticket']==ticket and r['stamp']<=r['seen'] for r in (d,f,h))
                  and service['seen'] < d['stamp'] <= f['stamp'] <= f['seen'] < h['stamp']
                  and d['seen'] <= f['seen'] and h['seen'] < tick, 'source consistency')
            destinations[ticket] = cell
        check(len(destinations)==2, 'separate results')
        main = replies[selected]
        check(main['key']==key and main['started']==service['started'] and
              wire(main['work'])==wire(service['work']), 'primary application')
        op = offers[selected][1]
        # Reference only from SQL order, operation and the ticket read from real bytes.
        other = destinations[selected]!=assigned
        truth = 'q'+str(op) if other else 'q0'
        check(op==plan[pos][v] and int(other)==plan[pos][2+v], 'design replay')
        alt, = set(destinations)-{selected}
        check(consumer(packet,key,begin,checked)==ack['answers'][pos], 'consumer')
        output = packet['results'][pos]
        check(output['key']==key,'readdressed answer')
        results.append(dict(key=key,mode=plan[2],q=truth,op=op,same=offers[alt][1]==op,
                            issue=issued-begin,receipt=received-begin,age=applied-begin,
                            sent=output['answers'], received=consumer(packet,key,begin,received),
                            applied=consumer(packet,key,begin,applied)))
    projections(records,frame,projection(plan[2]),flip)
    return results, max(stamps)


def audit(sessions, tables, *, observer=decide, consumer=apply, projection=lambda mode:mode):
    rows = []
    seen = set()
    last = 0
    for plan,issued,refs,receipts in sessions:
        check(len(issued)==len(refs)==len(receipts)==2, 'two versions')
        left,right = [r['key'] for r in issued[0]['frame']['rows']]
        unique(seen, [*left[:3],right[2]])
        for v,(msg,ref,ack) in enumerate(zip(issued,refs,receipts)):
            check(last < msg['begin'], 'serial versions')
            keys = [r['key'][:3] for r in msg['frame']['rows']]
            check(keys==[left[:3],left[:2]+[right[2]]], 'session continuity')
            pair,last = validate_version(tables,seen,plan,v,msg,ref,ack,observer,consumer,projection)
            rows.extend(pair)
    return rows


def metrics(rows, rule, stage='applied'):
    groups = {}
    time = {'sent':'issue','received':'receipt','applied':'age'}[stage]
    for r in rows:
        phase = r['q']
        answer = r[stage][rule]
        good = answer==[phase] and r[time]<AGE
        wrong = phase not in answer
        remaining = not good and not wrong
        for group in ('total',phase,r['mode'],r['mode']+'_'+phase,
                      'same' if r['same'] else 'different'):
            c = groups.setdefault(group,[0,0,0])
            c[0] += good
            c[1] += wrong
            c[2] += remaining
    passed = {g for g,(c,e,u) in groups.items() if 5*c>=4*(c+e+u) and 20*e<=c+e+u}
    modes = sorted({r['mode'] for r in rows})
    return dict(counts=groups,passed_phases=sorted(passed.intersection(PHASES)),
                passed_modes=[m for m in modes if all(m+'_'+q in passed for q in PHASES)])


def transitions(rows,rule):
    changes = Counter()
    control = Counter()
    delays = []
    for i in range(0,len(rows),4):
        for j in (0,1):
            a,b,peer = rows[i+j], rows[i+2+j], rows[i+1-j]
            check(a['key'][:3]==b['key'][:3], 'paired task')
            control['same_previous'] += a['q']==b['q']
            control['same_neighbour'] += peer['q']==b['q']
            control['correct_neighbour_prediction'] += peer['applied'][rule]==[b['q']]
            control['total'] += 1
            if a['q']==b['q']:
                continue
            correct = all(r['applied'][rule]==[r['q']] and r['age']<AGE for r in (a,b))
            changes['all'] += 1
            changes['confirmed'] += correct
            if 'q0' not in (a['q'],b['q']):
                changes['nonzero'] += 1
                changes['both'] += correct
                if correct:
                    delays.append(b['age'])
    return dict(changes=dict(changes), control=dict(control),
                passed=bool(changes['nonzero'] and 5*changes['both']>=4*changes['nonzero']),
                max_delay_ns=max(delays,default=None))


def report(rows,rules=RULES):
    result = dict(timing={t:[median(r[t] for r in rows),max(r[t] for r in rows),
                             sum(r[t]>=AGE for r in rows)] for t in ('issue','receipt','age')})
    for rule in rules:
        result[rule] = {stage:metrics(rows,rule,stage) for stage in ('sent','received','applied')}
        result[rule]['transitions'] = transitions(rows,rule)
    return result


if __name__ == '__main__':
    for node in SEALS:
        data = report(audit(*read(node)))
        print(node, json.dumps(data,sort_keys=True))
