"""Passive request inference for the holder, without outcome/label inputs."""
from collections import defaultdict
import json

import observe149 as wire
from assure151 import require
from prepare135 import read,freeze
from phase_request_tasks import ALL, matches
from phase_request_series import Intake,Link,Model as Base
from phase_request_series_boundary import Model as Parent
from phase_request_recurrence import Receiver,Model


def models():
    def unpack(d):
        return {freeze(k):tuple(v) for k,v in d}

    a,b,c = (read('model'+name) for name in ('160','160b','161'))
    original = Base(list(map(unpack,a['tables'])),a['cutoffs'])
    parent = Parent(list(map(unpack,b['tables'])),b['cutoffs'])
    return original,Model(parent,unpack(c['table']),c['cutoff'])


class Tasks:
    """One history per session, task and version. Never pool concurrent jobs."""
    def __init__(self, u):
        self.margin = 2*wire.ns(u)
        self.model = models()
        self.latest = {}
        self.retired = set()
        self.states = {}
        self.seen = set()

    def retire(self, scope):
        self.states.pop(scope,None)
        self.retired.add(scope)

    def group(self, at, calls, assignments):
        ids = {c.query.request for c in calls}
        require(len(ids)==len(calls) and self.seen.isdisjoint(ids))
        self.seen.update(ids)
        versions = defaultdict(set)
        proofs = defaultdict(list)
        grouped = defaultdict(list)
        for proof in assignments:
            require(proof.call.query.request in ids and proof.received<at)
            proofs[proof.call.query.request].append(proof)
        for c in calls:
            versions[c.scope[:2]].add(c.scope.version)
            grouped[c.scope].append(c)
        for pair,values in versions.items():
            previous = self.latest.get(pair,0)
            latest = max(previous,max(values))
            if previous and previous!=latest:
                self.retire(wire.Scope(*pair,previous))
            self.latest[pair] = latest
        output = {}
        self.awaiting = {}
        for scope,items in grouped.items():
            pair = scope[:2]
            # Contradictions retire this version. Missing evidence can be
            # supplied on closure, exclusively for subsequent groups.
            if (len(versions[pair])!=1 or scope.version!=self.latest[pair] or
                    any(len(proofs[c.query.request])!=1 or not
                        matches(c,proofs[c.query.request][0],at,self.margin) for c in items
                        if proofs[c.query.request])):
                self.retire(scope)
            if scope in self.retired:
                continue
            if scope not in self.states:
                self.states[scope] = Receiver(*self.model,prepared=True)
            owner = self.states[scope]
            answers = owner.begin(at,tuple(Intake(c.query,c.service) for c in items),complete=True)
            if not owner.valid:
                self.retire(scope)
                continue
            absent = [c for c in items if not proofs[c.query.request]]
            if absent:
                self.awaiting[scope] = absent
                continue
            for c,mask in zip(items,answers,strict=True):
                output[c.query.request] = mask
        return output

    def close(self,calls,links,at,delivered,late):
        proofs = defaultdict(list)
        for proof in late:
            require(proof.call.query.request in links and at<=proof.received<=delivered)
            proofs[proof.call.query.request].append(proof)
        for c in calls:
            if proofs[c.query.request] and c not in self.awaiting.get(c.scope,()):
                self.retire(c.scope)
        for scope in {c.scope for c in calls}:
            owner = self.states.get(scope)
            if owner is None:
                continue
            for c in self.awaiting.get(scope,()):
                found = proofs[c.query.request]
                if (len(found)!=1 or found[0].call!=c or
                        found[0].expires<=delivered+self.margin):
                    self.retire(scope)
                    break
            if scope in self.retired:
                continue
            group = tuple(links[item.query.request] for item in owner.pending)
            if not owner.finish(group):
                self.retire(scope)


def run(source,sink,u):
    stream = iter(source)
    previous = None
    state = Tasks(u)
    limits = defaultdict(list)
    groups = 0
    for raw in stream:
        row = wire.parse(raw)
        wire.strict(row,{'at','calls','assignments'})
        at = wire.ns(row['at'])
        require(previous is None or previous+state.margin<at)
        require(type(row['calls']) is list and 1<=len(row['calls'])<=4096 and
                type(row['assignments']) is list)
        calls = tuple(wire.call(x) for x in row['calls'])
        assignments = tuple(wire.assignment(x) for x in row['assignments'])
        answers = state.group(at,calls,assignments)
        for proof in assignments:
            limits[proof.call.query.request].append(proof)
        for c in calls:
            request = c.query.request
            answer = dict(c.scope._asdict(),request=request,at=at,
                          bound=request in answers,mask=answers.get(request,ALL))
            sink.write(json.dumps(answer,sort_keys=True,separators=(',',':'))+'\n')
        sink.flush()
        close = wire.parse(next(stream,b''))
        require(close.keys() in ({'at','delivered','links'},
                                  {'at','delivered','links','confirmations'}))
        previous = wire.ns(close['delivered'])
        require(wire.ns(close['at'])==at and previous>=at and type(close['links']) is list)
        links = {}
        for entry in close['links']:
            wire.strict(entry,{'request','after'})
            key = wire.opaque(entry['request'])
            require(key not in links)
            links[key] = Link(key,wire.opaque(entry['after']))
        require(links.keys()=={c.query.request for c in calls})
        late = close.get('confirmations',[])
        require(type(late) is list)
        state.close(calls,links,at,previous,tuple(wire.assignment(x) for x in late))
        groups+=1
    require(groups>0)
    return limits,groups
