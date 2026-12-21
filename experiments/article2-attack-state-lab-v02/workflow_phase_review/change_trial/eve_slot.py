"""Three-guest control. Both tasks write the same parts, only their destination may differ."""
import sys
from . import eve_blind as blind
from ..task_slot import estimate


PLAN = 'b51d9370ce1dea64be7154a230b1098f547bdddd'


class Consumer(blind.Consumer):
    script_name = 'eve_slot_peer.py'


class Registry(blind.m.Ledger):
    script_name = 'eve_slot_registry.py'


def register(call, opened):
    return call('registry',{k:opened['reply'][k] for k in blind.SCOPE})


def destinations(grant):
    return {k:grant['reply'][k] for k in ('approved','alternate')}


def predict(identity, prefix, grant, tick, ttl):
    scope = {k:grant['reply'][k] for k in (*blind.SCOPE,'approved')}
    scope.update(sent_ns=grant['sent_ns'], available_ns=grant['arrived_ns'])
    inputs = [(dict(reply=r['reply'],sent_ns=r['sent_ns'],arrived_ns=r['arrived_ns'],peer='reader'),
               dict(reply=w['reply'],sent_ns=w['sent_ns'],arrived_ns=w['arrived_ns'],peer='consumer'))
              for r,w in prefix]
    return estimate(identity, inputs, scope, tick, ttl)


def execute(folder, dmz, internal, registry):
    blind.execute(folder,dmz,internal,protocol=sys.modules[__name__],registry=registry)
