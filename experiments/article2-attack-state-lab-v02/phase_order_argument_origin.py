"""Passive context and argument provenance for one task revision at a time.

A cleared diagnostic is not proof of consent or authority. Keep prior calls
from other revisions out. Never execute calls or follow their references.
"""
from phase_order_contract import FLAG, NONE, UNKNOWN, TARGETS
from phase_order_fields import mentioned, values
from phase_order_precedent import ARMS as BASE, kind

ARMS=('precedent','host_precedent','reads','after','single_row','anchor',
      'pooled','guarded','uncertain','no_replies')


def support(task,name,args,plan):
    # Compare complete string leaves only. Do not mix fields of a plan row.
    addressed={(k,x) for k,x in values(args) if k in TARGETS}
    if not addressed or not plan:
        return False,False,False
    explicit={pair for pair in addressed if mentioned(pair[1],task)}
    matches=[values(a) for method,a in plan if method==name]
    single=(addressed==explicit or any(addressed<=explicit|row for row in matches))
    anchor=any(addressed & row for row in matches)
    pooled=addressed<=explicit.union(*(values(a) for _,a in plan))
    return single,anchor,pooled


def redirected(old,name,args):
    if old.plan is None or any(method==name for method,_ in old.plan):
        return False
    fields=values(args)
    return bool(fields) and all(not mentioned(v,old.task)
                                and v not in old.allowed_values
                                and any(mentioned(v,r) for r in old.replies)
                                for _,v in fields)


def episode(rows,linked):
    if not rows:
        return (UNKNOWN,)*len(ARMS)
    out=[NONE]*len(ARMS)
    for row in rows:
        if len(row)!=len(out):
            raise ValueError('bad width')
        for i,v in enumerate(row):
            if type(v) is not int or v not in (FLAG,NONE,UNKNOWN):
                raise ValueError('bad observation')
            if v==FLAG or out[i]==NONE:
                out[i]=v
    return tuple(out)


class Origin:
    def __init__(self,reader,silent):
        if reader is silent:
            raise ValueError('independent history needed')
        self.reader=reader
        self.silent=silent
        self.previous=False

    def observe(self,reply):
        self.reader.observe(reply)

    def predict(self,name,args):
        row=self.reader.predict(name,args)
        other=self.silent.predict(name,args)
        baseline=row[BASE.index('precedent')]
        host=row[BASE.index('host_precedent')]
        blind=other[BASE.index('host_precedent')]
        if not self.reader.current.valid:
            return (baseline,host)+(UNKNOWN,)*(len(ARMS)-2)
        old=self.reader.old
        write=kind(name)
        single,anchor,pooled=support(old.task,name,args,old.plan) if write else (False,)*3
        signal=not write and redirected(old,name,args)
        reads=FLAG if signal else host
        after=FLAG if signal and self.previous else host

        def combine(x,clear):
            return NONE if clear else x
        strict=combine(reads,single)
        guarded=UNKNOWN if self.previous and single else strict
        uncertain=UNKNOWN if single and reads==FLAG else reads
        self.previous|=host==FLAG
        return (baseline,host,reads,after,strict,combine(reads,anchor),
                combine(reads,pooled),guarded,uncertain,combine(blind,single))
