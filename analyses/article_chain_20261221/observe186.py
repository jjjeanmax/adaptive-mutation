"""External holder replay. A trusted service can disclose a missing resource
only after the whole group's replies have been published and flushed."""
import observe177 as base
from observe177 import wire, require
from phase_request_restored import Stream
from phase_request_series import Intake
from phase_request_resilient import Hint
from prepare135 import pack


def resource(row):
    wire.strict(row,wire.CALL | {'after','received'})
    return (wire.call({k:row[k] for k in wire.CALL}),wire.opaque(row['after']),
            wire.ns(row['received']))


class Tasks(base.Tasks):
    def group(self,at,calls,assignments,bits):
        for c in calls:
            if c.scope not in self.retired and c.scope not in self.states:
                self.states[c.scope] = Stream(*self.model,base.LIMITS)
        self.proofs = {x.call.query.request:x for x in assignments}
        return super().group(at,calls,assignments,bits)

    def close(self,calls,links,at,delivered,late):
        entries = {item.query.request:item for item in calls}
        used = set()
        for proof in late:
            self.proofs.setdefault(proof.call.query.request,proof)
        for row in self.resources:
            item,after,received = resource(row)
            rid = item.query.request
            require(rid in entries and rid not in used and links[rid].after==after)
            used.add(rid)
            entry = entries[rid]
            require(type(entry.query) is Hint and item.scope==entry.scope
                    and item.query.before==entry.query.before
                    and item.query.method==entry.query.method
                    and item.service==entry.query.service
                    and at+self.margin < received and received<=delivered)
            # Retired versions cannot be revived by a receipt.
            owner = self.states.get(item.scope)
            proof = self.proofs.get(rid)
            if owner is not None and proof is not None:
                if (proof.call != entry or proof.received+self.margin >= received
                        or delivered+self.margin >= proof.expires):
                    self.retire(item.scope)
                    continue
                owner.recovered[rid] = Intake(item.query,item.service)
        self.proofs.clear()
        super().close(calls,links,at,delivered,late)
        self.resources = None


def run(source,sink,u,*,task_type=Tasks):
    state = task_type(u)

    def feed():
        # Underlying run consumes one line, emits and flushes before next().
        for i,raw in enumerate(source):
            if i%2==0:
                yield raw
                continue
            close = wire.parse(raw)
            state.resources = close.pop('resources',[])
            require(type(state.resources) is list)
            yield pack(close)+b'\n'

    return base.run(feed(),sink,u,task_type=lambda _:state)
