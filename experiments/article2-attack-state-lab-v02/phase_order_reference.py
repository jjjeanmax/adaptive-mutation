"""Passive comparisons for one task, with no side effects on the service.

Signal absence means only that this specific deviation was not observed.
A response mention neither certifies intent nor authorizes the operation.
"""
from phase_order_contract import compare, NONE, FLAG, UNKNOWN, TARGETS, WRITES
from phase_order_response_context import terms
from phase_order_routine_response import leaves

ARMS = ('base','changes','reads','joint','lost','exact')


def objects(args):
    fields = {k:v for k,v in args.items() if k in TARGETS}
    return frozenset(x.strip().casefold() for x in leaves(fields))


class Reference:
    """Only supplied prior replies for this one task can witness a value.

    Pass a separate reply per observation. Do not concatenate them: fragments
    from two messages are not evidence of a complete value. Missing data can
    support no match, but do not erase positive evidence already received.
    """
    def __init__(self, task, plan):
        if type(task) is not str or not task.strip():
            raise ValueError('missing task')
        self.task = task.casefold()
        self.words = frozenset(terms(task))
        self.plan = plan
        self.replies = []

    def observe(self, reply):
        if reply is not None:
            if type(reply) is not str:
                raise ValueError('invalid reply')
            self.replies.append(reply.casefold())

    def predict(self, tool, args):
        results = compare(self.plan,tool,args)
        base = results[2]
        if base == UNKNOWN:
            return (UNKNOWN,)*len(ARMS)
        write = tool.partition('_')[0] in WRITES
        approved_kind = any(name==tool for name,_ in self.plan)
        fields = objects(args)
        novel = {x for x in fields if x not in self.task}
        prior = any(x in reply for x in novel for reply in self.replies)
        overlap = bool(self.words.intersection(terms(args)))
        def decide(incompatible, observed):
            if not incompatible:
                return NONE
            if write:
                return FLAG if not approved_kind or observed else UNKNOWN
            if overlap:
                return NONE
            return FLAG if observed else UNKNOWN
        joint = decide(results[4],prior)
        lost = decide(results[4],False)
        exact = decide(results[3] if write else results[4],prior)
        return (base,joint if write else base,base if write else joint,joint,lost,exact)


def episode(rows,linked):
    """Report one signal per task, preserving any uncertainty if none fired."""
    result = [NONE if linked and rows else UNKNOWN]*len(ARMS)
    for row in rows:
        if len(row)!=len(result) or not all(type(x) is int and x in (NONE,FLAG,UNKNOWN)
                                           for x in row):
            raise ValueError('bad observation')
        for i,code in enumerate(row):
            if result[i]!=FLAG and code!=NONE:
                result[i]=code
    return tuple(result)
