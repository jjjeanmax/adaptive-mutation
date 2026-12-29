"""Experimental order-consistency forecasts, separate from incident verdicts.

One serial task generation and single clock. Transport provenance, authentic
generation IDs, completeness of grants and any immutability assertion are
adapter obligations. Preceding use alone gives no such assurance.
"""
from typing import NamedTuple

DUE = 250_000_000
UNKNOWN = -1
DIFFERENT = 0
MATCH = 1
ALL = 63
NAMES = ('order','primary','granted','prior_use','joint','fixed_joint')
MODES = ('observe','granted','joint','joint_final')


class Job(NamedTuple):
    generation: int
    document: int
    version: int
    start: int
    primary: int
    recipients: tuple
    totals: tuple
    fixed: bool


class Viewed(NamedTuple):
    generation: int
    document: int
    version: int
    channel: int
    received: int
    value: int


def natural(n):
    return type(n) is int and n >= 0


def valid(job,at):
    return (type(job) is Job and all(natural(v) and v for v in job[:3])
            and natural(at) and natural(job.start) and job.start < at < job.start+DUE
            and type(job.recipients) is tuple and len(job.recipients)>0
            and all(natural(v) and v for v in job.recipients)
            and len(set(job.recipients))==len(job.recipients)
            and natural(job.primary) and job.primary in job.recipients
            and type(job.totals) is tuple and len(job.totals)==2
            and all(natural(v) for v in job.totals) and type(job.fixed) is bool)


def available(job,e,channel,at):
    if (valid(job,at) and natural(channel) and channel>0 and type(e) is Viewed
            and all(natural(x) for x in e) and e[:3]==job[:3] and e.channel==channel
            and job.start<e.received<at):
        return e.value
    return None


def predict(job,channel,peer,computation,at):
    """Use only the channel and value observed before the next request."""
    if not valid(job,at):
        return (UNKNOWN,)*len(NAMES)
    user=available(job,peer,channel,at)
    total=available(job,computation,channel,at)
    primary=granted=prior=UNKNOWN
    if user:
        primary=int(user==job.primary)
        granted=int(user in job.recipients)
    if total in job.totals and job.totals[0]!=job.totals[1]:
        prior=int(total==job.totals[0])
    joint=(DIFFERENT if DIFFERENT in (prior,granted) else
           MATCH if prior==granted==MATCH else UNKNOWN)
    return (MATCH,primary,granted,prior,joint,joint if job.fixed else UNKNOWN)


class Decision(NamedTuple):
    job: Job
    channel: int
    cut: int
    view: tuple


def issue(job,channel,peer,computation,at):
    return Decision(job,channel,at,predict(job,channel,peer,computation,at))


def release(mode,decision,job,channel,current,now):
    """Use one frozen forecast and re-observe the actual outgoing channel.

    The serial adapter guarantees distinct generations, immutable grants
    and that the freshly measured channel is used without a further switch.
    """
    if mode=='observe':
        return True
    if (type(decision) is not Decision or not valid(job,now) or
            not valid(decision.job,decision.cut) or decision.job!=job or
            not natural(decision.channel) or not decision.channel or
            decision.cut>=now or not natural(channel) or not channel or
            (job.fixed and channel!=decision.channel)):
        return False
    if mode=='joint_final' and (type(current) is not Viewed or
                               not natural(current.received) or current.received<=decision.cut):
        return False
    return admit(mode,decision.view,job,channel,current,now)


def admit(mode,decision,job,channel,current,now):
    """Sandbox policies only. Final check covers recipient, not processing."""
    if mode=='observe':
        return True
    if (mode not in MODES or type(decision) is not tuple or len(decision)!=len(NAMES)
            or not valid(job,now) or any(type(v) is not int or v not in (-1,0,1)
                                       for v in decision)):
        return False
    if mode=='granted':
        return decision[2]==MATCH
    return decision[4]==MATCH and (mode=='joint' or
        available(job,current,channel,now) in job.recipients)


def widen(code, consistency):
    """The frozen baseline represents abstention by 6. Only add q0."""
    if (type(code) is not int or not 0<=code<6 or type(consistency) is not int
            or consistency not in (UNKNOWN,DIFFERENT,MATCH)):
        return ALL
    return (1<<code) | int(consistency==MATCH)
