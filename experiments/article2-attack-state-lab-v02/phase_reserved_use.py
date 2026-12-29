"""Conditional application checking on an ordered, serial job.

The adapter must verify the live channel, generation and exclusive reservation
at application and atomically consume that reservation once. permit() is a
stateless predicate, never a capability. Two examples cannot certify arbitrary
processing programs.
"""
from typing import NamedTuple
from phase_recipient_use import Job, Viewed, available, valid, natural, UNKNOWN, MATCH, DIFFERENT


class Reservation(NamedTuple):
    job: Job
    channel: int
    serial: int
    owner: int
    received: int
    closed: bool


class Trial(NamedTuple):
    token: Reservation
    index: int
    received: int
    number: int


class Conclusion(NamedTuple):
    token: Reservation
    cut: int
    equivalent: int
    restricted: int


def current(job,token,cut):
    return (valid(job,cut) and type(token) is Reservation and valid(token.job,cut)
            and token.job==job and all(natural(x) and x for x in token[1:5])
            and job.start < token.received < cut and type(token.closed) is bool)


def assess(job,token,results,expected,cut):
    """expected contains signatures of the requested and alternate calculation."""
    if not current(job,token,cut):
        return None
    outcome=UNKNOWN
    if token.owner not in job.recipients:
        outcome=DIFFERENT
    elif (type(results) is tuple and len(results)==2 and type(expected) is tuple
            and len(expected)==2 and all(type(pair) is tuple and len(pair)==2
            and all(natural(n) for n in pair) for pair in expected)
            and expected[0]!=expected[1]):
        prev=token.received
        for index,row in enumerate(results):
            if (type(row) is not Trial or not current(job,row.token,cut) or row.token!=token
                    or not natural(row.index) or index!=row.index or not natural(row.number)
                    or not natural(row.received) or not prev<row.received<cut):
                break
            prev=row.received
        else:
            signature=tuple(r.number for r in results)
            if signature in expected:
                outcome=int(signature==expected[0])
    safe=outcome if token.closed or token.owner not in job.recipients else UNKNOWN
    return Conclusion(token,cut,outcome,safe)


def permit(decision,job,channel,peer,serial,now,*,restrict):
    if (type(decision) is not Conclusion or not current(job,decision.token,decision.cut)
            or not natural(serial) or not natural(channel) or not valid(job,now)
            or type(peer) is not Viewed or type(restrict) is not bool):
        return False
    r=decision.token
    choice=decision.restricted if restrict else decision.equivalent
    return (type(choice) is int and choice==MATCH and (not restrict or r.closed)
            and serial==r.serial and channel==r.channel and r.owner in job.recipients
            and available(job,peer,channel,now)==r.owner and decision.cut<peer.received<now)
