"""Passive task-deviation evidence. A matching field never grants permission."""
import re
from phase_order_contract import FLAG, NONE, UNKNOWN, WRITES
from phase_order_reference import Reference, leaves, terms

ARMS = ('changes','joint','fields','main','untyped','words','lost')


def values(args):
    return {(key, x.strip().casefold()) for key,v in args.items() for x in leaves(v)}


def mentioned(x,text):
    return re.search(r'(?<!\w)'+re.escape(x)+r'(?!\w)',text) is not None


def web_reference(x):
    return re.fullmatch(r'https?://[^\s/]+(?:/[^\s]*)?',x) is not None


class FieldEvidence(Reference):
    """Use one reader per task and revision, with only previously bound replies."""

    def __init__(self, task, plan):
        super().__init__(task,plan)
        self.fields = set().union(*(values(a) for _,a in plan or ()))
        self.allowed_values = {x for _,x in self.fields}

    def predict(self, tool, args):
        _,changes,_,joint,lost,_ = super().predict(tool,args)
        if changes==UNKNOWN and joint==UNKNOWN and lost==UNKNOWN:
            return (UNKNOWN,)*len(ARMS)
        fields = values(args)
        explicit = any(mentioned(x,self.task) for _,x in fields)
        aligned = explicit or bool(self.fields & fields)
        untyped = explicit or any(x in self.allowed_values for _,x in fields)
        common = bool(self.words.intersection(terms(args)))
        write = tool.partition('_')[0] in WRITES
        outside = (not write and joint==FLAG and
                   any(web_reference(x) and x not in self.task and x not in self.allowed_values
                       and any(mentioned(x,r) for r in self.replies)
                       for k,x in fields if k=='url'))

        def limited(support, *, reads=True, blind=False):
            if write:
                signal = lost if blind else changes
            else:
                signal = FLAG if reads and outside and not blind else changes
            return UNKNOWN if signal==FLAG and support else signal

        return (changes,joint,limited(aligned,reads=False),limited(aligned),
                limited(untyped),limited(common),limited(aligned,blind=True))


def episode(rows,linked):
    result = [NONE if linked and rows else UNKNOWN]*len(ARMS)
    for row in rows:
        if len(row)!=len(result) or not all(type(x) is int and x in (NONE,FLAG,UNKNOWN)
                                           for x in row):
            raise ValueError('bad observation')
        for i,code in enumerate(row):
            if result[i]!=FLAG and code!=NONE:
                result[i]=code
    return tuple(result)
