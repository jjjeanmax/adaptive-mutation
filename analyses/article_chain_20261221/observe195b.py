"""Passive task stream retaining original masks after a break in continuity.

Input 194, optionally with a 'gap' boolean on an intake only. A true value
discards all change histories before this group, never phase evidence,
key retirement or assignment checks. This covers loss of continuity for
the directional signal only. Unverified base lineages require a new scope.
"""
import json
import sys

import observe195 as old
from observe195 import wire, require
from phase_request_change_gap import LocalChange, NAMES


class Tasks(old.Tasks):
    def group(self, at, calls, assignments, bits):
        for c in calls:
            if c.scope not in self.retired and c.scope not in self.observers:
                self.observers[c.scope] = LocalChange()
        return super().group(at, calls, assignments, bits)


def run(source, sink, u):
    state = Tasks(u)

    def inputs():
        for i,line in enumerate(source):
            if not i%2:
                data = wire.parse(line)
                flag = data.pop('gap',False)
                require(type(flag) is bool)
                if flag:
                    state.observers.clear()
                line = json.dumps(data,separators=(',',':')).encode()+b'\n'
            yield line

    class Output:
        def write(self, text):
            row = json.loads(text)
            item = state.current.get(row['request'])
            require(row['bound']==(item is not None))
            if item is not None:
                require(row['mask']==item.raw==item.phases)
            events = item.signals if item else (None,)*len(NAMES)
            row['changes'] = {k:value._asdict() if value else None
                              for k,value in zip(NAMES,events,strict=True)}
            sink.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')

        def flush(self):
            sink.flush()

    return old.base.old.run(inputs(), Output(), u, task_type=lambda _:state)


if __name__ == '__main__':
    run(sys.stdin.buffer,sys.stdout,int(sys.argv[1]))
