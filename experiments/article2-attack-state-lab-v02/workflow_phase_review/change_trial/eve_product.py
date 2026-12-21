"""Online same-file control. One host sets scope, another reads, a third computes."""
from types import SimpleNamespace
from . import eve_blind as blind
from .eve_slot import register
from ..task_product import estimate


PLAN = 'a91bc3df86a4abadeb9c2f69d40cfa20d9df82bd'
BLOCKS = {'a':0, 'b':4, 'c':16}
SESSIONS = 81
PRIVATE_FIELDS = ('width','data')


class Consumer(blind.Consumer):
    sessions = SESSIONS
    script_name = 'eve_product_peer.py'


class Registry(blind.m.Ledger):
    script_name = 'eve_product_registry.py'

    def __init__(self, stack, client, width):
        super().__init__(stack, client)
        config = dict(width=width)
        blind.require(self.call(config) == config, 'wrong experimental condition')


def destinations(grant):
    return {k:grant['reply'][k] for k in ('slot','width')}


def inputs(prefix, grant):
    scope = {k:grant['reply'][k] for k in (*blind.SCOPE,'slot','width')}
    scope.update(sent_ns=grant['sent_ns'], available_ns=grant['arrived_ns'])

    def project(row):
        return {k:row[k] for k in ('sent_ns','arrived_ns','peer','reply')}

    return [(project(read),project(write)) for read,write in prefix], scope


def predict(identity, prefix, grant, tick, ttl):
    return estimate(identity, *inputs(prefix, grant), tick, ttl)


def execute(folder, dmz, internal, registry):
    folder.mkdir(exist_ok=False)
    for block, width in BLOCKS.items():
        protocol = SimpleNamespace(Consumer=Consumer, SESSIONS=SESSIONS, PLAN=PLAN,
                                   PRIVATE_FIELDS=PRIVATE_FIELDS, register=register,
                                   destinations=destinations, predict=predict,
                                   Registry=lambda stack, client, w=width: Registry(stack,client,w))
        blind.execute(folder/block,dmz,internal,protocol=protocol,registry=registry)
