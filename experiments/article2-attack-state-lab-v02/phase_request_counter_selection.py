"""Passive counters for a single in-flight group. One consumer, one publisher.

An immutable tuple of actual counter references can be published before the
payload work ends. The consumer may take it once. Counters are local to the
group and never actuate a service. A new group requires a fresh object.
"""
from typing import NamedTuple
from phase_request_history import key

UNKNOWN = (63,63)


class Selection(NamedTuple):
    scope: object
    cells: tuple


class Counters:
    def __init__(self, names):
        if (type(names) is not tuple or not 1<=len(names)<=4096
                or not all(map(key,names)) or len(set(names))!=len(names)):
            raise ValueError('request names')
        self.names = names
        self.scope = object()
        self.slots = [{} for _ in names]
        self.used = False
        self.unknown = self.choose(self.scope,tuple((n,UNKNOWN) for n in names))

    def choose(self,scope,pairs):
        if (scope is not self.scope or type(pairs) is not tuple or len(pairs)!=len(self.names)):
            return None
        cells = []
        for record,name,mapping in zip(pairs,self.names,self.slots,strict=True):
            if (type(record) is not tuple or len(record)!=2 or not key(record[0])
                    or record[0]!=name or type(record[1]) is not tuple or len(record[1])!=2
                    or any(type(x) is not int or not 0<x<64 for x in record[1])):
                return None
            cells.append(mapping.setdefault(record[1],[record[1],0]))
        return Selection(self.scope,tuple(cells))

    def take(self,selection):
        if self.used:
            raise RuntimeError('already used')
        self.used = True
        if (type(selection) is not Selection or selection.scope is not self.scope
                or type(selection.cells) is not tuple or len(selection.cells)!=len(self.slots)
                or not all(any(item is value for value in slot.values())
                           for item,slot in zip(selection.cells,self.slots,strict=True))):
            return self.unknown.cells
        return selection.cells
