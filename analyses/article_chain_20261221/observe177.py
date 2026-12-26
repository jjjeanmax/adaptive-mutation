"""Read-only holder stream for indexed estimates with partial disclosure.

The intake may include one current equality bit. It is not a property of a
prior assignment. No operation audit register or phase label is read here.
"""
from collections import defaultdict
import json

import observe170 as old
from observe170 import ALL, LIMITS, Link, REDACTED, STAMPS, matches, require, wire
from phase_request_indexed import Observer
from phase_request_resilient import Hint

FIELDS = REDACTED | {'method', 'service'}


def call(row):
    """Parse an assignment-compatible entry, without a runtime bit."""
    require(type(row) is dict)
    if row.keys() != FIELDS:
        return old.call(row)
    require(row['method'] in ('GET','POST'))
    bare = old.call({k:row[k] for k in REDACTED})
    query = Hint(*bare.query,row['method'],wire.ns(row['service']))
    return old.Partial(bare.scope,query)


def current(row,bits):
    require(type(row) is dict)
    if 'repeated' not in row:
        return call(row)
    wire.strict(row,FIELDS | {'repeated'})
    require(type(row['repeated']) is bool)
    entry = call({k:row[k] for k in FIELDS})
    bits[entry.query.request] = row['repeated']
    return entry


def assignment(row):
    require(type(row) is dict and STAMPS<=row.keys())
    entry = call({k:v for k,v in row.items() if k not in STAMPS})
    return wire.Assignment(entry,wire.ns(row['received']),wire.ns(row['expires']))


def intake(entry,bits):
    x = old.intake(entry)
    return x._replace(repeated=bits.get(x.request)) if type(x) is Hint else x


class Tasks(old.Tasks):
    """Same proof and retirement rules as 170, separate per-task history."""
    def prepare(self,owner,items,bits):
        return tuple(intake(c,bits) for c in items)

    def group(self,at,calls,assignments,bits):
        ids = {c.query.request for c in calls}
        require(len(ids)==len(calls) and self.seen.isdisjoint(ids))
        self.seen.update(ids)
        versions = defaultdict(set)
        proofs = defaultdict(list)
        grouped = defaultdict(list)
        for proof in assignments:
            request = proof.call.query.request
            require(request in ids and proof.received<at)
            proofs[request].append(proof)
        for c in calls:
            versions[c.scope[:2]].add(c.scope.version)
            grouped[c.scope].append(c)
        for pair,values in versions.items():
            prior = self.latest.get(pair,0)
            latest = max(prior,max(values))
            if prior and prior!=latest:
                self.retire(wire.Scope(*pair,prior))
            self.latest[pair] = latest
        output = {}
        self.awaiting = {}
        for scope,items in grouped.items():
            pair = scope[:2]
            if (len(versions[pair])!=1 or scope.version!=self.latest[pair] or
                    any(len(found)!=1 or not matches(c,found[0],at,self.margin)
                        for c in items if (found:=proofs[c.query.request]))):
                self.retire(scope)
            if scope in self.retired:
                continue
            if scope not in self.states:
                self.states[scope] = Observer(*self.model,LIMITS)
            owner = self.states[scope]
            answers = owner.begin(at,self.prepare(owner,items,bits),complete=True)
            if not owner.valid:
                self.retire(scope)
                continue
            absent = [c for c in items if not proofs[c.query.request]]
            if absent:
                # Quarantine this task group. A late proof can retain its
                # history on close, never narrow the already emitted reply.
                self.awaiting[scope] = absent
                continue
            for c,answer in zip(items,answers,strict=True):
                output[c.query.request] = answer[2]
        return output


def run(source,sink,u,*,task_type=Tasks):
    stream = iter(source)
    previous_end = None
    state = task_type(u)
    limits = defaultdict(list)
    groups = 0
    for raw in stream:
        row = wire.parse(raw)
        wire.strict(row,{'at','calls','assignments'})
        at = wire.ns(row['at'])
        require(previous_end is None or previous_end+state.margin<at)
        require(type(row['calls']) is list and 1<=len(row['calls'])<=4096 and
                type(row['assignments']) is list)
        bits = {}
        calls = tuple(current(x,bits) for x in row['calls'])
        assignments = tuple(assignment(x) for x in row['assignments'])
        answers = state.group(at,calls,assignments,bits)
        for proof in assignments:
            limits[proof.call.query.request].append(proof)
        for entry in calls:
            request = entry.query.request
            reply = dict(entry.scope._asdict(),request=request,at=at,
                         bound=request in answers,mask=answers.get(request,ALL))
            sink.write(json.dumps(reply,sort_keys=True,separators=(',',':'))+'\n')
        sink.flush()
        close = wire.parse(next(stream,b''))
        require(close.keys() in ({'at','delivered','links'},
                                  {'at','delivered','links','confirmations'}))
        previous_end = wire.ns(close['delivered'])
        require(wire.ns(close['at'])==at and previous_end>=at and type(close['links']) is list)
        links = {}
        for entry in close['links']:
            wire.strict(entry,{'request','after'})
            key = wire.opaque(entry['request'])
            require(key not in links)
            links[key] = Link(key,wire.opaque(entry['after']))
        require(links.keys()=={c.query.request for c in calls})
        late = close.get('confirmations',[])
        require(type(late) is list)
        state.close(calls,links,at,previous_end,tuple(assignment(x) for x in late))
        groups += 1
    require(groups>0)
    return limits,groups
