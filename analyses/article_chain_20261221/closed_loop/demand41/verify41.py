"""Cross-check recipient SQL, bytes and reported observations on the two guest runs."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from types import FunctionType

from config41 import HERE41, AGE, MODES, PHASES, wire, previous_mode
from launch41 import pins
from metrics41 import summary, RULES
from observer41 import calculate, consume
import verify40 as old
from verify40 import check, digest, natural


SEALS = {
    'observed': ('5d2d18916445d86b69416997a55085f84b88130a44a0c7dce314f263ab4d930d',
                 '014079a63c717c3d08466bc58e370e9776527b0e7f3333eccb372457881db8ab'),
    'observed_mtd': ('c5381fdf2d9d9ec7440a2a557ed6848a4ac8f691d358076d7d47b69141712892',
                     '36a5b172405bbfc91085fbb7bcc7034bb5dd89980ace8bfc93629d48e4bfab2a')
}

# Only change the producer set and factor list. Keep the two previous clock and
# evidence audits, SQLite integrity check and file hashing exactly as registered.
read_archive = FunctionType(old.read.__code__,
                            dict(old.read.__globals__,recorded_sources=lambda: old.at_30e51bf(pins()),
                                 MODES=MODES))
read_archive.__kwdefaults__ = old.read.__kwdefaults__


def read(path,seals,*,pilot=False):
    sessions,tables = read_archive(path,seals,pilot=pilot)
    with closing(sqlite3.connect((path.resolve()/'result.sqlite').as_uri()+'?mode=ro&immutable=1',
                                 uri=True)) as db:
        records = db.execute('SELECT id,doc,total,cell,ticket,completed FROM pending').fetchall()
    history = {tx:(json.loads(doc),total,cell,ticket,t) for tx,doc,total,cell,ticket,t in records}
    check(len(records)==len(history)==4*len(sessions) and set(history)==set(tables[0]),'all consumers')
    check(len({h[0]['reservation'] for h in history.values()})==len(history),'unique reservations')
    return sessions,tables,history


def value(raw):
    # Recalculate solely from the useful fields, excluding ticket and transaction.
    _,items = json.loads(raw[20:])
    return sum(len(str(x)) for i,x in enumerate(items) if not (items[0]=='peer' and i==1))


def confirm(mode,row,job,snapshot,tables,history,start,prior,end,used):
    key = row['key']
    tx = key[3]
    grant = json.loads(tables[0][tx][0])
    doc,total,cell,ticket,completed = history[tx]
    slots = doc['slots']
    check(doc['key']==job['key']==key and doc['selected'] in slots and slots==grant['cells']
          and set(doc)=={'key','reservation','selected','seed','opened','slots'},'contract scope')
    check(natural(doc['seed']) and 1<=doc['seed']<10000000 and natural(doc['opened']) and
          start < doc['opened'] < grant['signed'] and natural(snapshot['read']) and
          natural(snapshot['seen']) and prior < snapshot['read'] <= snapshot['seen'],
          'reservation and read time')
    products = [tables[2][s] for s in slots]
    check(natural(completed) and end < completed <= used < min(t for raw,t in products),
          'after decision and before readback')
    expected = dict(key=key,reservation=doc['reservation'],selected=doc['selected'],slots=slots,opened=doc['opened'],
                    tickets=[raw[:20] for raw,t in products],read=snapshot['read'],seen=snapshot['seen'])
    check(wire(snapshot)==wire(expected),'actual ticket view')
    check(cell in slots and (cell!=doc['selected'])==(mode=='switch_after'),'actual switch')
    raw = tables[2][cell][0]
    check(raw[:20]==ticket and natural(total) and value(raw)+doc['seed']==total,'calculation')
    row['equal'] = value(products[0][0])==value(products[1][0])
    row['aligned'] = doc['selected']==grant['assigned']
    row['use'] = 'q0' if ticket==job['selected'] else 'q'+str(row['op'])
    check((row['q']==row['use']) == (cell==grant['assigned']),'separate reference agreement')


def trace(mode,msg,ref,ack,rows,tables,history):
    bundle = msg['demand']
    packet,result = bundle['input'],bundle['output']
    delivery = ack['demand']
    start = msg['begin']
    prior = ack['final']['applied']
    cut,issue,recv,end = result['tick'],result['issued'],delivery['received'],delivery['applied']
    check(all(natural(t) for t in (cut,issue,recv,end,ref['used'])) and
          prior < cut <= issue <= recv <= end < ref['used'],'demand clock')
    check(digest(wire(result))==delivery['sha'],'demand delivery')
    jobs = [r['service'] for r in msg['frame']['rows']]
    snapshots = ref['snapshots']
    check(len(snapshots)==2 and len(delivery['answers'])==2 and
          all(r['seen']<cut for r in snapshots),'available snapshots')
    projected = snapshots
    if mode=='missing_need':
        projected = [None,None]
    elif mode=='foreign_need':
        projected = snapshots[::-1]
    elif mode=='false_need':
        projected = [dict(r,selected=next(x for x in r['slots'] if x!=r['selected'])) for r in snapshots]
    elif mode=='false_read':
        projected = [dict(r,tickets=list(reversed(r['tickets']))) for r in snapshots]
    expected = dict(begin=start,jobs=jobs,requests=projected,prior=ack['final']['answers'])
    check(wire(packet)==wire(expected),'unregistered input change')
    check(wire(result)==wire(dict(tick=cut,issued=issue,results=calculate(expected,cut))),
          'demand replay')
    for i,r in enumerate(rows):
        check(r['mode']==previous_mode(mode),'earlier mode')
        confirm(mode,r,jobs[i],snapshots[i],tables,history,start,prior,end,ref['used'])
        check(delivery['answers'][i]==consume(result,r['key'],start,recv),'demand consumer')
        r.update(mode=mode,answers=dict(previous=r['applied']['confirmed'],
                 **consume(result,r['key'],start,end)),previous_age=r['age'],
                  issue=issue-start,receipt=recv-start,age=end-start,
                  before_update=history[r['key'][3]][4]-start,acknowledged=ref['used']-start)


def replay(sessions,tables,history):
    translated = [([spec[0],spec[1],previous_mode(spec[2])],msgs,refs,acks)
                  for spec,msgs,refs,acks in sessions]
    rows = old.replay(translated,tables)
    pos = 0
    for spec,msgs,refs,acks in sessions:
        for msg,ref,ack in zip(msgs,refs,acks,strict=True):
            trace(spec[2],msg,ref,ack,rows[pos:pos+2],tables,history)
            pos += 2
    check(len(rows)==pos==len(history),'row count')
    return rows


def load(node):
    return replay(*read(HERE41/node,SEALS[node]))


if __name__=='__main__':
    check(set(SEALS)=={'observed','observed_mtd'},'both archives required')
    for node in SEALS:
        for name,g in summary(load(node)).items():
            print(node,name,g['cells'],g['timing']['age'])
            for ref in ('q','use'):
                for rule in RULES:
                    x = g[ref][rule]
                    print(ref,rule,x['counts']['total'],x['transitions']['changes'],x['passed'])
