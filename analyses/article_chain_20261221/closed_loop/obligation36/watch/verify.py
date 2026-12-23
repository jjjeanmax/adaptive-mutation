"""Reproduce the two observation trials offline. Never use payloads for predictions."""
from collections import Counter
import json
import sys

from watchdog import AGE, HERE, MODES, METHODS, wire, decide, usable
from deploy_watch import pins
sys.path.insert(0, str(HERE.parent))
from audit import check, archives, replay, report, CONDITIONS

SEALS = {
    'observed': ('e25b8360a7c10d8a0f5874925e3c361503892a35190e15caa44d1476e0357cc8',
                 '81c0fb3ed72fde1aa68c555302cf5574c745ff892391485ad28bed3e87ac176d'),
    'observed_mtd': ('d71bb88e5bfd8d321d8e8a3596678e229d6f5f58efec9d2992a2de7b4b7799c9',
                     'ff14e8e4f77cf276de201063b193b160f58d52bc3248dccdd35572b5e10bf31b')
}


def verify_events(scenario, frame, ref, products):
    targets, extra = [], []
    for row in frame['rows']:
        key, witness = row['key'], row['witness']
        cell, ticket, raw, _ = products[key[3]+'0']
        sibling, = set(row['roster'].values())-{cell}
        check(row['service']['seen'] <= witness['armed'] <= min(x['written'] for x in ref['reports'])
              and max(x['seen'] for x in ref['reports']) <= witness['seen'] < frame['tick'], 'time')
        width = len(wire([key[3], ticket, json.loads(raw)]))
        targets.append(cell)
        size = dict(normal=0, loss=0, noise=1, collision=width)[scenario]
        if size:
            extra.append(sibling)
        check(witness['key'] == key and witness['ticket'] == ticket and
              witness['sizes'] == {cell:width, sibling:size}, 'size or binding')
        events = ([] if scenario in ('loss','collision') else ref['first']) + ref['extra']
        check(witness['changed'] == [c for c in events if c in {cell, sibling}], 'event stream')
    check(sorted(ref['first']) == sorted(targets) and sorted(ref['extra']) == sorted(extra), 'watch scope')


def deadline_stage(frame, receipt):
    deadline = frame['begin'] + AGE
    pair = frame['rows']
    if receipt['applied'] < deadline:
        return 'timely'
    checkpoints = (
        ('owner', max(r['order']['received'] for r in pair)),
        ('offers', max(o['seen'] for r in pair for o in r['offers'])),
        ('service', max(r['service']['seen'] for r in pair)),
        ('witness', max(r['witness']['seen'] for r in pair)),
        ('issue', frame['issued']), ('consumer', receipt['applied']))
    return next(name for name,stamp in checkpoints if stamp >= deadline)


def load(node):
    sessions, tables = archives(node, base=HERE, seals=SEALS, sources=pins)
    check(Counter(tuple(s[2:]) for s,*_ in sessions) ==
          {(m,x):25 for m in CONDITIONS for x in MODES}, 'modes')
    rows = replay(sessions, tables, observer=decide, consumer=usable)
    for i,(spec, frames, refs, acks) in enumerate(sessions):
        for v,(frame, ref, ack) in enumerate(zip(frames,refs,acks)):
            verify_events(spec[3], frame, ref, tables[2])
            rows[i*4+v*2]['packet'] = deadline_stage(frame,ack)
        for r in rows[i*4:i*4+4]:
            r['scenario'] = spec[3]
    return rows


def summary(rows):
    out = report(rows, METHODS)
    out['packets'] = Counter(r['packet'] for r in rows[::2])
    for step in ('current','final'):
        for method in METHODS:
            out[step][method]['scenario'] = {
                x:report([r for r in rows if r['scenario'] == x], (method,))[step][method]['total']
                for x in MODES}
    return out


if __name__ == '__main__':
    for node in SEALS:
        print(node, json.dumps(summary(load(node)), sort_keys=True))
