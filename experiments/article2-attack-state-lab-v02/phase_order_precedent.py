"""Passive task checks against earlier operations from other executions.

A match only tests consistency with a particular precedent. No record here
certifies permission, innocence, a real incident or its phase.
"""
from collections import Counter
import re

from phase_order_contract import FLAG, NONE, UNKNOWN, WRITES, READS, canonical
from phase_order_fields import FieldEvidence
from phase_order_routine_response import leaves

ARMS = ('changes','main','words','prefix','anywhere','verb','cautious',
        'swapped','precedent','alone','host','host_precedent')


def words(text):
    return set(re.findall(r'[^\W_]+',text.casefold()))


def kind(name):
    if type(name) is not str:
        return None
    v = name.partition('_')[0]
    return True if v in WRITES else False if v in READS else None


class Sequence:
    """Hashable keys use typed JSON with case and list order preserved."""
    def __init__(self):
        self.all = []
        self.changes = []
        self.counts = Counter()
        self.block = Counter()
        self.valid = True

    def append(self,name,args):
        mark = kind(name)
        if mark is None or type(args) is not dict:
            self.valid = False
            return None
        try:
            token = canonical((name,args))
        except (ValueError,TypeError):
            self.valid = False
            return None
        self.all.append(token)
        self.counts[token] += 1
        if mark:
            self.changes.append(token)
            self.block.clear()
        else:
            self.block[token] += 1
        return token


class Example:
    """No pooling of read capacity across different reference executions."""
    def __init__(self,calls):
        self.order = Sequence()
        self.blocks = [Counter()]
        self.names = set()
        for name,args in calls:
            token = self.order.append(name,args)
            if token is None:
                break
            self.names.add(name)
            if kind(name):
                self.blocks.append(Counter())
            else:
                self.blocks[-1][token]+=1

    def accepts(self,current,token,write):
        if not current.valid or not self.order.valid:
            return False
        n = len(current.changes)
        if current.changes!=self.order.changes[:n]:
            return False
        if write:
            return True
        return current.block[token]<=self.blocks[n][token]


def episode(rows,linked):
    # A missing plan is not a reason to clear an empty task.
    if not rows:
        return (UNKNOWN,)*len(ARMS)
    out = [NONE]*len(ARMS)
    for row in rows:
        if len(row)!=len(out):
            raise ValueError('invalid width')
        for i,v in enumerate(row):
            if type(v) is not int or v not in (NONE,FLAG,UNKNOWN):
                raise ValueError('invalid result')
            if v==FLAG or out[i]==NONE:
                out[i]=v
    return tuple(out)


class ObservedRoutine:
    def __init__(self,task,plan,examples,swapped):
        self.old = FieldEvidence(task,plan)
        self.terms = words(task)
        self.examples = examples
        self.swapped = swapped
        self.current = Sequence()

    def observe(self,reply):
        self.old.observe(reply)

    def predict(self,name,args):
        write = kind(name)
        key = self.current.append(name,args)
        if key is None:
            return (UNKNOWN,)*len(ARMS)
        changes,_,_,main,*_ = self.old.predict(name,args)
        by_text = NONE if any(words(v)&self.terms for v in leaves(args)) else FLAG
        def match(bank):
            return any(e.accepts(self.current,key,write) for e in bank)
        ok = match(self.examples)
        prefix = any(e.order.valid and self.current.valid and
                     self.current.all==e.order.all[:len(self.current.all)] for e in self.examples)
        anywhere = any(e.order.valid and e.order.counts[key] for e in self.examples)
        verb = any(e.order.valid and name in e.names for e in self.examples)
        def new(agree):
            return NONE if agree else main
        host = main
        if write is False and main==NONE and args.get('url'):
            # Diagnostic specified in 272A. Never follow a reference.
            address = args['url']
            if type(address) is str and self.old.plan is not None:
                from phase_order_reference import Reference
                from phase_order_fields import mentioned, values
                address = address.strip().casefold()
                if (re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?:[/?#][^\s]*)?',address)
                        and address not in self.old.task and address not in self.old.allowed_values
                        and any(mentioned(address,r) for r in self.old.replies)
                        and Reference.predict(self.old,name,args)[3]==FLAG):
                    fields = values(args)
                    aligned = (self.old.fields & fields or
                               any(mentioned(v,self.old.task) for _,v in fields))
                    host = UNKNOWN if aligned else FLAG
        return (changes,main,by_text,new(prefix),new(anywhere),new(verb),
                UNKNOWN if ok and main==FLAG else main,new(match(self.swapped)),
                new(ok),NONE if ok else UNKNOWN,host,NONE if ok else host)
