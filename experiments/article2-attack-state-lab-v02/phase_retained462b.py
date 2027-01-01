"""Passive serial-lane estimator retaining starts separately from codes."""
from functools import lru_cache
from phase_transfer461c import TRANSFER, Memory, Prefixes
from phase_request_graph402 import ALL, _check_op, _check_code
from phase_marginal447 import maximum

ARMS = ('prep','deleted','slot','kinds','retain')


class Ledger:
    """One current operation at most. A missed result never removes its start."""
    def __init__(self):
        self.recent = self.prep = ()
        self.pending = None

    def begin(self,op):
        _check_op(op)
        if self.pending is not None:
            raise ValueError('unfinished request')
        self.pending = op
        return self.prep if op in TRANSFER else self.recent

    def finish(self,code,*,forget=False):
        if self.pending is None:
            raise ValueError('no start')
        op = self.pending
        _check_code(code)
        if forget:
            if code is not None:
                raise ValueError('slot-only observation cannot have a code')
            self.recent = self.recent[-5:] + ((None,None),)
            # Even membership of this operation in the preparation is unknown.
            self.prep = self.prep[-2:] + ((None,None),)
        else:
            self.recent = self.recent[-5:] + ((op,code),)
            if op not in TRANSFER:
                self.prep = (() if op=='G' else self.prep[-2:]) + ((op,code),)
        self.pending = None


def keys(h,op):
    if len(h)<2:
        yield op,h
    else:
        for i in range(len(h)-1):
            yield op,h[i:]


class Votes:
    """Marginalise missing codes over their training frequencies."""
    def __init__(self):
        self.table = {}

    def add(self,h,op,q):
        if type(q) is not int or q not in range(6):
            raise ValueError('invalid label')
        for k in keys(h,op):
            self.table.setdefault(k,[0]*6)[q] += 1

    def issue(self,h,op):
        for k in keys(h,op):
            if k in self.table:
                return maximum(self.table[k])
        return ALL


def prefixes(h):
    # Mask all subsets lazily at query time instead of expanding six codes.
    return tuple(op for op,_ in h)


def learn(lines):
    examples = []
    deleted,slot,kinds = Votes(),Votes(),Votes()
    exact = {}
    for line in lines:
        current = Memory()
        arms = [(Memory(),Ledger()) for _ in range(5)]
        for t,(op,code,q) in enumerate(line):
            if code is None:
                raise ValueError('complete training data expected')
            h = current.context(op)
            examples.append((h,op,q))
            for o,a in keys(h,op):
                k = o,prefixes(a)
                counts = exact.setdefault(k,{}).setdefault(tuple(c for _,c in a),[0]*6)
                counts[q] += 1
            kinds.add(tuple((o,None) for o,c in h),op,q)
            for offset,(short,blind) in enumerate(arms):
                deleted.add(short.context(op),op,q)
                slot.add(blind.begin(op),op,q)
                if t%5==offset:
                    blind.finish(None,forget=True)
                else:
                    blind.finish(code)
                    short.finish(op,code)
            current.finish(op,code)

    @lru_cache(maxsize=16384)
    def retained(h,op):
        for o,a in keys(h,op):
            candidates = exact.get((o,prefixes(a)))
            if not candidates:
                continue
            votes = [0]*6
            for codes,row in candidates.items():
                if all(code is None or code==c for (_,code),c in zip(a,codes,strict=True)):
                    for i,n in enumerate(row):
                        votes[i] += n
            if sum(votes):
                return maximum(votes)
        return ALL
    return Prefixes(examples),deleted,slot,kinds,retained


def forecast(model,line,offset):
    if offset is not None and (type(offset) is not int or offset not in range(5)):
        raise ValueError('invalid loss position')
    ref,deleted,slot,kinds,retained = model
    short,blind,logged = Memory(),Ledger(),Ledger()
    for i,(op,code,_) in enumerate(line):
        h = short.context(op)
        b = blind.begin(op)
        a = logged.begin(op)
        # Decide before passing any information on loss or current status.
        yield (ref.issue(h,op)[0],deleted.issue(h,op),slot.issue(b,op),
               kinds.issue(tuple((o,None) for o,c in a),op),retained(a,op))
        if i%5==offset:
            blind.finish(None,forget=True)
            logged.finish(None)
        else:
            short.finish(op,code)
            blind.finish(code)
            logged.finish(code)
