"""Passive response to three successive row assignments within one synthetic operation."""
from dataclasses import dataclass
import re

PHASES = ('q0','q3','q5')
POLICIES = ('open','current','history','cautious')
BOUND = ('session','task','version','operation')
ROWS = [[11,21],[12,22],[13,23]]
ID = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
TTL = 5_000_000_000


def uncertain():
    return dict(phases={p:list(PHASES) for p in POLICIES},
                allow={p:p=='open' for p in POLICIES})


def interpret(history):
    """Triples are permitted row, actually selected key row and value row."""
    if not 1<=len(history)<=3:
        return uncertain()
    grants = []
    for grant,key,value in history:
        if any(type(n) is not int or n not in range(3) for n in (grant,key,value)):
            return uncertain()
        grants.append(grant)
    if len(set(grants)) not in (1,len(grants)):
        return uncertain()
    current = grants[-1]
    if key==value==current:
        direct = temporal = ['q0']
        safe = list(PHASES)
    elif (key==current) != (value==current):
        target,code = (key,'q3') if key!=current else (value,'q5')
        direct = [code]
        if len(grants)==3 and target==grants[-2]!=grants[0]:
            temporal = safe = ['q0']
        elif len(grants)==3 and target==grants[0]!=grants[-2]:
            temporal = [code]
            safe = ['q0',code]
        else:
            temporal = safe = ['q0',code]
    else:
        return uncertain()
    return dict(phases=dict(open=list(PHASES),current=direct,history=temporal,cautious=safe),
                allow=dict(open=True,current=direct==['q0'],history=temporal==['q0'],
                           cautious=safe==['q0'] and direct==['q0']))


def integer(x):
    return type(x) is int and x>=0


def identifier(value):
    return type(value) is str and ID.fullmatch(value) is not None


def valid_table(rows):
    return rows==ROWS and all(integer(n) for row in rows for n in row)


@dataclass(frozen=True)
class Cut:
    identity: tuple
    part: int
    start: int
    end: int
    oldest: int
    nonces: frozenset
    triple: tuple


def read(identity,part,packets,tick):
    start = end = oldest = None
    nonces = set()
    for channel, packet in zip(('source','worker','audit'),packets,strict=True):
        if packet is None or packet['peer'] != channel:
            return None
        sent, arrived = packet['sent_ns'],packet['arrived_ns']
        if not (integer(sent) and integer(arrived) and sent<=arrived<tick
                and tick-arrived<TTL and (end is None or end<=sent)):
            return None
        if start is None:
            start,oldest = sent,arrived
        end = arrived
        req,ans = packet['request'],packet['reply']
        if (not identifier(req['nonce']) or req['nonce'] in nonces
                or type(req['version']) is not int or type(req['part']) is not int
                or tuple(req[k] for k in BOUND)!=identity or req['part']!=part
                or any(type(ans[k]) is not type(v) or ans[k]!=v for k,v in req.items())):
            return None
        nonces.add(req['nonce'])
        if channel=='source':
            grant = ans['grant']
            if not integer(grant) or grant>2 or not valid_table(ans['rows']):
                return None
        elif channel=='worker':
            if (not integer(req['grant']) or req['grant']!=grant or not valid_table(req['rows'])
                    or not valid_table(ans['rows'])):
                return None
            observed = tuple(ans[k] for k in ('key','value','hit','stored'))
            if not all(map(integer,observed)):
                return None
        else:
            measured = tuple(ans[k] for k in ('key','value','hit','stored'))
            if not all(map(integer,measured)) or measured!=observed:
                return None
    key,value,hit,stored = measured
    if key*7!=hit or stored!=value or not 11<=key<=13 or not 21<=value<=23:
        return None
    return Cut(identity,part,start,end,oldest,frozenset(nonces),(grant,key-11,value-21))


class Observer:
    """One bounded state per operation. The condition index and label are never features."""

    def __init__(self,identity):
        self.identity = tuple(identity.get(k) for k in BOUND)
        self.cuts = []
        self.failed = False
        self.last = -1
        self.nonces = set()

    def observe(self,part,source,worker,audit,tick):
        if self.failed:
            return uncertain()
        self.failed = True
        session,task,version,operation = self.identity
        if (not all(identifier(x) for x in (session,task,operation))
                or len({session,task,operation})!=3 or not integer(version) or version<1
                or not integer(tick) or not integer(part) or not 1<=part<=3
                or part!=len(self.cuts)+1 or tick<=self.last):
            return uncertain()
        try:
            event = read(self.identity,part,(source,worker,audit),tick)
        except (KeyError,ValueError,TypeError,AttributeError):
            return uncertain()
        if (event is None or event.start<self.last or event.nonces & self.nonces
                or any(tick-x.oldest>=TTL for x in self.cuts)):
            return uncertain()
        if self.cuts:
            grants = [x.triple[0] for x in self.cuts]+[event.triple[0]]
            if len(set(grants)) not in (1,len(grants)):
                return uncertain()
        self.nonces.update(event.nonces)
        self.last = tick
        self.cuts.append(event)
        self.failed = False
        return interpret([x.triple for x in self.cuts])
