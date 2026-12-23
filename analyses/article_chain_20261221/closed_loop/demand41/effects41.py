"""Counterfactual calculations after collection, never part of a live prediction."""
from collections import Counter
import json

from config41 import HERE41, OLD, wire
from verify41 import SEALS, check, read, replay, value


def contribution(raw):
    # Independent evaluation of the five allowed payloads, using the
    # documented accounting convention instead of the worker implementation.
    tx,data = json.loads(raw[20:])
    options = [(5,['alpha']),(4,[True]),(10,['match','alpha']),
               (9,['peer',tx,'store']),(10,['copy','record'])]
    hits = [(i,n) for i,(n,fields) in enumerate(options,1) if wire(data)==wire(fields)]
    check(len(hits)==1,'unexpected input')
    return hits[0]


def probe(raw):
    tx,data = json.loads(raw[20:])
    kind,units = contribution(raw)
    check(value(raw)==units,'contribution')
    def pack(ticket,tx,data):
        return (ticket+wire([tx,data]).decode('ascii')).ljust(160)
    alias = 'z'*20
    check(alias not in (raw[:20],tx),'test alias')
    check(value(pack(alias,alias,data))==units,'identifier dependency')
    if kind==4:
        data[1] = alias
        check(value(pack(raw[:20],alias,data))==units,'link metadata')
    if kind==2:
        data[0] = False
    else:
        data[-1] += 'x'
    check(value(pack(raw[:20],tx,data))==units+1,'field dependency')
    return kind,units


def evaluate(rows,tables,history):
    stats = {g:Counter() for g in ('old','extra','full','switch_after')}
    for r in rows:
        tx = r['key'][3]
        doc,total,cell,ticket,_ = history[tx]
        other, = set(doc['slots'])-{cell}
        raw = tables[2][cell][0]
        alt = tables[2][other][0]
        kind,units = probe(raw)
        other_kind,other_units = probe(alt)
        check(raw[:20]==ticket and doc['seed']+units==total,'wrong effective input')
        check((kind==other_kind)==r['same'] and (units==other_units)==r['equal'],'control strata')
        check((r['aligned']==(r['mode']!='switch_after'))==(r['q']==r['use']),'supplier agreement')
        for label in ('full','old' if r['mode'] in OLD else 'extra',r['mode']):
            if label not in stats:
                continue
            c = stats[label]
            c['transactions'] += 1
            c['same_operation'] += int(kind==other_kind)
            c['same_total'] += int(units==other_units)
            c['distinct_operations_same_total'] += int(kind!=other_kind and units==other_units)
            c['different_total'] += int(units!=other_units)
            c['changed_slot'] += int(doc['selected']!=cell)
            c['changed_slot_and_total'] += int(doc['selected']!=cell and units!=other_units)
            c['conflicting_orders'] += int(not r['aligned'])
            c['same_two_references'] += int(r['q']==r['use'])
    return {k:dict(c) for k,c in stats.items()}


if __name__=='__main__':
    for node,seals in SEALS.items():
        sessions,tables,history = read(HERE41/node,seals)
        rows = replay(sessions,tables,history)
        for group,counts in evaluate(rows,tables,history).items():
            print(node,group,counts)
