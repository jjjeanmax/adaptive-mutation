"""Passive diagnostics for same-action, same-object and quantity agreement.

Supply one observer per task revision. Only a separate, pre-existing plan
and complete earlier routine examples for this assignment may be used.
A diagnostic match is never authorization or evidence of any phase.
"""
from collections import Counter
import json
from phase_order_argument_origin import Origin, FLAG, NONE, UNKNOWN, kind
from phase_order_contract import TARGETS, canonical
from phase_order_fields import mentioned, values

ARMS=('host_precedent','single_row','method','quantities','address','examples',
      'limited','conflict','without_example','no_plan','without_replies')


def quantities(obj,path=()):
    """Numbers and booleans retain their full path, JSON type and value."""
    if type(obj) is dict:
        for name,value in sorted(obj.items()):
            yield from quantities(value,path+(name,))
    elif type(obj) is list:
        for i,value in enumerate(obj):
            yield from quantities(value,path+(i,))
    elif type(obj) in (float,int,bool):
        yield path,canonical(obj)


def targets(args):
    return {k:v for k,v in args.items() if k in TARGETS}


def inspect(task,name,args,plan):
    rows=[v for method,v in plan or () if method==name]
    dest=targets(args)
    addressed=values(dest)
    stated={pair for pair in addressed if mentioned(pair[1],task)}
    named=bool(addressed)
    places=canonical(dest)
    amounts=list(quantities(args))
    method=amount=address=conflict=False
    for row in rows:
        allowed=targets(row)
        same=places==canonical(allowed)
        compatible=named and addressed<=stated|values(allowed)
        method|=compatible
        equal=amounts==list(quantities(row))
        # Never use the absence of an address as evidence for matching
        # two different requests. Permit only full equality in that case.
        exact=canonical(args)==canonical(row)
        amount|=(compatible and equal) or exact
        address|=(same and named and equal) or exact
        conflict|=same and not equal
    return method,amount,address,conflict and not address


def examples(archive,name,args):
    for example in archive:
        if not example.order.valid:
            continue
        rows=[json.loads(token) for token in example.order.all]
        if any(n==name and canonical(targets(v))==canonical(targets(args))
               and list(quantities(v))==list(quantities(args))
               and (values(targets(args)) or canonical(v)==canonical(args)) for n,v in rows):
            yield sum(n==name for n,_ in rows)


class Silent:
    def __init__(self,reader):
        self.reader=reader
        self.last_host=UNKNOWN

    def predict(self,name,args):
        from phase_order_precedent import ARMS as BASE
        row=self.reader.predict(name,args)
        self.last_host=row[BASE.index('host_precedent')]
        return row


class Check:
    def __init__(self,reader,silent):
        if reader is silent:
            raise ValueError('independent history needed')
        self.base=Origin(reader,Silent(silent))
        self.counts=Counter()

    def observe(self,reply):
        self.base.observe(reply)

    def predict(self,name,args):
        prediction=self.base.predict(name,args)
        host,reads,single=prediction[1],prediction[2],prediction[4]
        reader=self.base.reader
        if not reader.current.valid:
            return (host,single)+(UNKNOWN,)*(len(ARMS)-2)
        if not kind(name):
            exact=any(examples(reader.examples,name,args))
            return (host,single)+(reads,)*7+(NONE if exact else UNKNOWN,prediction[9])
        self.counts[name]+=1
        n=self.counts[name]
        old=reader.old
        method,amount,address,conflict=inspect(old.task,name,args,old.plan)
        limits=list(examples(reader.examples,name,args))
        bound=sum(m==name for m,_ in old.plan or ())
        exact=bool(limits)
        limited=(amount and n<=bound) or n<=max(limits,default=0)

        def resolve(supported):
            # A missing method or unsupported extra call cannot cancel a flag.
            return NONE if supported else reads

        uncertain=UNKNOWN if conflict and reads==NONE else resolve(limited and not conflict)
        # Re-evaluate the silent control independently of the visible replies.
        blind=self.base.silent
        blind_host=blind.last_host
        return (host,single,resolve(method),resolve(amount),resolve(address),
                resolve(amount or exact),resolve(limited),uncertain,resolve(amount and n<=bound),
                NONE if exact else UNKNOWN,NONE if limited else blind_host)
