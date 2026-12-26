"""Shadow observer for status histories. The published mask is always 186.

The holder has to provide an authoritative, task-local return log in the
closing line. A missing return breaks history in the affected lane. No
record from a closing line can narrow a reply in the corresponding group.
"""
from collections import defaultdict
import json
import sys

import observe186 as old
from observe186 import wire, require, pack
import predict192b as trained
from phase_request_prior_shape import Call, History, Closed
from phase_request_persistence import Answers, project
from phase_request_history import ALL, Query


class Tasks(old.Tasks):
    def __init__(self,u):
        super().__init__(u)
        self.fit = trained.trained()
        self.histories = {}

    def retire(self,scope):
        self.histories.pop(scope,None)
        super().retire(scope)

    def group(self,at,calls,assignments,bits):
        base = super().group(at,calls,assignments,bits)
        groups = defaultdict(list)
        self.shadow = {}
        for call in calls:
            q = call.query
            groups[call.scope].append(call)
            mask = base.get(q.request,ALL)
            self.shadow[q.request] = Answers(mask,mask,mask,mask)
        self.pending = {}
        for scope,items in groups.items():
            if any(item.query.request not in base or not hasattr(item.query,'method')
                   for item in items):
                self.histories.pop(scope,None)
                continue
            h = self.histories.setdefault(scope,History())
            batch = tuple(Call(x.query.request, x.query.before, x.query.method,
                               type(x.query) is Query) for x in items)
            rows = h.begin(at,batch)
            self.pending[scope] = batch
            for call,context in zip(batch,rows,strict=True):
                value = project(context,base[call.request],*self.fit)
                self.shadow[call.request] = value
        return base

    def close(self,calls,links,at,delivered,late):
        # The base reader checks every request ID, closure link and assignment.
        super().close(calls,links,at,delivered,late)
        received = {}
        for row in self.results:
            wire.strict(row,{'request','after','received','status'})
            rid = wire.opaque(row['request'])
            require(rid in links and rid not in received
                    and wire.opaque(row['after'])==links[rid].after)
            stamp = wire.ns(row['received'])
            require(at+self.margin < stamp <= delivered
                    and 100 <= wire.ns(row['status']) <= 599)
            received[rid] = row['status']
        for scope,batch in self.pending.items():
            if scope in self.retired:
                continue
            h = self.histories[scope]
            # Receipt loss also breaks continuity. Only the code view is
            # used, so no path or its shape is requested from the holder.
            if any(x.visible and x.request not in received for x in batch):
                self.histories.pop(scope,None)
                continue
            h.close(tuple(Closed(x.request,links[x.request].after,
                                 received.get(x.request),(0,0)) for x in batch))
        self.pending.clear()
        self.results = None


def run(source,sink,u,*,task_type=Tasks):
    state = task_type(u)

    def feed():
        for i,raw in enumerate(source):
            if i%2==0:
                yield raw
                continue
            row = wire.parse(raw)
            require(type(row) is dict)
            state.results = row.pop('results',[])
            require(type(state.results) is list)
            yield pack(row)+b'\n'

    class Writer:
        def write(self,line):
            row = json.loads(line)
            variants = state.shadow[row['request']]
            require(row['mask']==variants.base)
            row['shadow'] = variants._asdict()
            sink.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')

        def flush(self):
            sink.flush()

    return old.run(feed(),Writer(),u,task_type=lambda _:state)


if __name__ == '__main__':
    run(sys.stdin.buffer,sys.stdout,int(sys.argv[1]))
