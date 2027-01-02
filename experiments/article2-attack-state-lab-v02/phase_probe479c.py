"""On-demand one-bit recovery from the preceding response of a serial task."""
from functools import lru_cache


class Probe:
    """Tracks all compatible states, for a fixed declared response alphabet.

    The query itself uses only the *next* operation symbol and observed
    history. Only the service, simulated separately, knows the hidden status.
    """
    MODES = ('union','success','conflict','ask','sparse')

    def __init__(self,table):
        self.table = table
        self.alphabet = {op:tuple(sorted(k for k in links if k is not None))
                         for op,(_,links) in table[0].items()}
        if not self.alphabet or any(not 1<=len(keys)<=3 for keys in self.alphabet.values()):
            raise ValueError('need 1..3 known outcomes')
        self._split = lru_cache(maxsize=16384)(self._expand)
        self._choice = lru_cache(maxsize=16384)(self._choose)
        self.mask = lru_cache(maxsize=16384)(self._mask)

    def _expand(self,states,op):
        responses = self.alphabet[op]
        columns = {k:set() for k in responses}
        for state in states:
            links = self.table[state][op][1]
            if links.keys()-{None} != columns.keys():
                raise ValueError('changed response alphabet')
            for k in responses:
                columns[k].add(links[k])
        return tuple((k,frozenset(v)) for k,v in columns.items())

    def _mask(self,states,op):
        mask = 0
        for state in states:
            mask |= self.table[state][op][0]
        if not 0 < mask < 64:
            raise ValueError('unreachable or invalid state')
        return mask

    def _choose(self,states,last,op):
        options = self._split(states,last)
        masks = [(k,self.mask(s,op)) for k,s in options]
        full = self.mask(frozenset().union(*(s for k,s in options)),op)
        size = full.bit_count()
        candidates = []
        for k,m in masks:
            rest = 0
            for other,x in masks:
                if k!=other:
                    rest |= x
            if not rest:
                continue
            left,right = m.bit_count(),rest.bit_count()
            if min(left,right) < size:
                candidates.append((max(left,right),left+right,k!=409,k))
        return min(candidates)[-1] if candidates else None

    def start(self,mode):
        if mode not in self.MODES:
            raise ValueError('unknown mode')
        return Cursor(self,mode)


class Cursor:
    def __init__(self,model,mode):
        self.model,self.mode = model,mode
        self.states = frozenset((0,))
        self.previous = self.operation = None

    def question(self,op):
        if self.operation is not None or op not in self.model.alphabet:
            raise ValueError('invalid issue order')
        last = self.previous
        if last is None or self.mode=='union':
            return None
        if self.mode in ('ask','sparse'):
            return self.model._choice(self.states,last,op)
        key = 409 if self.mode=='conflict' else 200
        return key if key in self.model.alphabet[last] else None

    def begin(self,op,reply=None):
        key = self.question(op)
        if reply is not None and (key is None or type(reply) is not bool):
            raise ValueError('unexpected binary response')
        if self.previous is not None:
            options = self.model._split(self.states,self.previous)
            self.states = frozenset().union(*(s for k,s in options
                                             if reply is None or (k==key)==reply))
            if not self.states:
                raise ValueError('impossible answer')
            self.previous = None
        self.operation = op
        return self.model.mask(self.states,op)

    def finish(self,code):
        op = self.operation
        if op is None:
            raise ValueError('no active request')
        if code is None:
            self.previous = op
        else:
            if type(code) is not int or code not in self.model.alphabet[op]:
                raise ValueError('unmodelled service response')
            self.states = dict(self.model._split(self.states,op))[code]
        self.operation = None
