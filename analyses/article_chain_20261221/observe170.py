"""Passive holder-side observer for complete and explicitly redacted requests.

The holder supplies every request in a trusted stream, including its scope,
entry key and completion link. Redacted fields carry no inferred values.
A reply is emitted before reading the closing record. No policy is invoked.
"""
from collections import defaultdict
import json
from typing import NamedTuple

import observe149 as wire
import observe161 as previous
from assure151 import require
from prepare135 import read, freeze
from phase_request_history import ALL
from phase_request_series import Intake, Link
from phase_request_series_boundary import Model as Parent
from phase_request_recovery import Missing
from phase_request_bridge import Observer

# Frozen training limits from 146. No archive or clock traces required.
LIMITS = (1985111060, 1704883532, 1809321940, 1853135059, 1781382878)
REDACTED = wire.COMMON | {'before'}
STAMPS = {'received', 'expires'}


class Partial(NamedTuple):
    scope: wire.Scope
    query: Missing


def call(row):
    require(type(row) is dict)
    if row.keys()==wire.CALL:
        return wire.call(row)
    wire.strict(row,REDACTED)
    require(type(row['version']) is int and row['version']>0)
    scope = wire.Scope(wire.opaque(row['session']),wire.opaque(row['task']),row['version'])
    return Partial(scope,Missing(wire.opaque(row['request']),wire.opaque(row['before'])))


def assignment(row):
    require(type(row) is dict and STAMPS<=row.keys())
    entry = call({k:v for k,v in row.items() if k not in STAMPS})
    return wire.Assignment(entry,wire.ns(row['received']),wire.ns(row['expires']))


def matches(entry,proof,at,margin):
    # Both sides passed the same strict validation, including redaction shape.
    return (type(entry) is type(proof.call) and entry==proof.call and
            proof.received<at-margin and proof.expires>at+margin)


def models():
    original,model = previous.models()
    b = read('model160b')
    tables = [{freeze(k):tuple(v) for k,v in tab} for tab in b['tables']]
    parent = Parent(tables,b['cutoffs'])
    return original,model,parent


def make_observer(uncertainty_ns=0, *, fitted=None):
    """Reuse only immutable model parameters. Each task gets new live state."""
    return Observer(*(models() if fitted is None else fitted),LIMITS,prepared=False,uncertainty_ns=uncertainty_ns)


def intake(entry):
    if type(entry) is Partial:
        return entry.query
    return Intake(entry.query,entry.service)


class Tasks(previous.Tasks):
    """Use 161 retirement and closure semantics for each task version."""
    def __init__(self,u):
        self.uncertainty_ns = wire.ns(u)
        self.margin = 2*self.uncertainty_ns
        self.model = models()
        self.latest = {}
        self.retired = set()
        self.states = {}
        self.seen = set()

    def group(self,at,calls,assignments):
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
                self.states[scope] = make_observer(self.uncertainty_ns,fitted=self.model)
            owner = self.states[scope]
            answers = owner.begin(at,tuple(map(intake,items)),complete=True)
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
                output[c.query.request] = answer.chosen
        return output


def run(source,sink,u):
    stream = iter(source)
    previous_end = None
    state = Tasks(u)
    limits = defaultdict(list)
    groups = 0
    for raw in stream:
        row = wire.parse(raw)
        wire.strict(row,{'at','calls','assignments'})
        at = wire.ns(row['at'])
        require(previous_end is None or previous_end+state.margin<at)
        require(type(row['calls']) is list and 1<=len(row['calls'])<=4096 and
                type(row['assignments']) is list)
        calls = tuple(call(x) for x in row['calls'])
        assignments = tuple(assignment(x) for x in row['assignments'])
        answers = state.group(at,calls,assignments)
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
