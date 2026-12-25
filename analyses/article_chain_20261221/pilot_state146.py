"""Passive two-axis diagnostic, outside the frozen pilot132 protocol.

Use once at a serialized receiver checkpoint. 'read_current' reads the actual
attempt under the receiver's lock, on the same monotonic clock as this caller.
It is a trusted dependency. It receives only a fresh local challenge, not the
expected binding, phase or a proposed work status. A cached reply from another
read is insufficient. Neither axis is used to infer the other or to actuate.
"""
from collections import Counter
import sys
from time import perf_counter_ns
from typing import NamedTuple

import pilot132 as pilot
from adaptive95 import ALL


class Attempt(NamedTuple):
    session: str
    task: str
    version: int
    token: object  # New object minted by the local recipient on every retry.


class Reading(NamedTuple):
    challenge: object
    attempt: Attempt
    sampled_ns: int
    state: str  # Explicitly observed, never inferred from silence.


class Report(NamedTuple):
    work: str = 'unknown'
    work_reason: str = 'unavailable'
    work_age_ns: int | None = None
    phases: tuple = ALL
    phase_reason: str = 'invalid_reply'
    phase_age_bound_ns: int | None = None


def natural(x):
    return type(x) is int and x>=0


def enrolled(a):
    return (type(a) is Attempt and pilot.alias(a.session) and pilot.alias(a.task)
            and natural(a.version) and a.version>0 and type(a.token) is object)


def phase(a, snapshot, reply):
    """The frozen reply covers a session and task, not a particular attempt."""
    pilot.validate(snapshot)
    pilot.check(snapshot['session']==a.session and type(reply) is dict
                and set(reply)=={'session','until_ns','tasks'} and pilot.alias(reply['session'])
                and natural(reply['until_ns']) and type(reply['tasks']) is list
                and len(reply['tasks'])==2)
    for row in reply['tasks']:
        pilot.check(type(row) is dict and set(row)=={'task','request_ns','possible','reason','label'}
                    and pilot.alias(row['task']) and natural(row['request_ns'])
                    and type(row['possible']) is list and type(row['reason']) is str
                    and (row['label'] is None or type(row['label']) is str))
        values = row['possible']
        pilot.check(all(type(q) is int and q in ALL for q in values))
        if row['reason'] in ('immediate','refreshed'):
            pilot.check(len(values)==1)
        else:
            pilot.check(row['reason'] in ('missing_source','no_followup','uncertain','pending')
                        and tuple(values)==ALL and row['label'] is None)
    # Copy the result before the receiver callback. Add the entire actual
    # elapsed duration at use. No absolute clocks from other processes.
    row = pilot.at_use(snapshot,reply,0)[a.task]
    values = next(v['possible'] for v in reply['tasks'] if v['task']==a.task)
    return (tuple(values) if row['label'] is not None else ALL,
            row['reason'],row['age_bound_ns'])


def at_use(expected, snapshot, reply, sent_ns, read_current, *, clock=perf_counter_ns):
    """Report W at sampling, and Q for the earlier pilot observation.

    sent_ns is the caller's observe send time. Each returned age expires
    strictly at 250 ms. Return no assertion of continuing work after use.
    """
    if not enrolled(expected):
        return Report(work_reason='invalid_binding',phase_reason='invalid_binding')
    try:
        values,reason,offset = phase(expected,snapshot,reply)
    except (ValueError,TypeError,KeyError,StopIteration):
        values,reason,offset = ALL,'invalid_reply',None
    challenge = object()
    try:
        before = clock()
    except Exception:
        return Report(work_reason='clock',phase_reason='clock')
    try:
        reading = read_current(challenge) if callable(read_current) else None
    except Exception:
        reading = None
    try:
        now = clock()
    except Exception:
        return Report(work_reason='clock',phase_reason='clock')
    if not natural(before) or not natural(now) or now<before:
        return Report(work_reason='clock',phase_reason='clock')
    age = None
    if not natural(sent_ns) or sent_ns>before:
        values,reason = ALL,'clock'
    elif offset is not None:
        age = offset + now - sent_ns
        if age>=pilot.DUE:
            values,reason = ALL,'expired'
    result = Report(phases=values,phase_reason=reason,phase_age_bound_ns=age)
    if reading is None:
        return result
    if (type(reading) is not Reading or reading.challenge is not challenge
            or not enrolled(reading.attempt) or reading.attempt!=expected
            or reading.attempt.token is not expected.token):
        return result._replace(work_reason='unbound')
    if not natural(reading.sampled_ns) or not before<=reading.sampled_ns<=now:
        return result._replace(work_reason='clock')
    age = now-reading.sampled_ns
    if age>=pilot.DUE:
        return result._replace(work_reason='expired',work_age_ns=age)
    if type(reading.state) is not str or reading.state not in ('active','queued','finished'):
        return result._replace(work_reason='unconfirmed')
    return result._replace(work=reading.state,work_reason='observed',work_age_ns=age)


def audit():
    """Paired interface controls on every task in each synthetic block of 145.

    No real work receipts exist here. Supply every contrasting status on
    exactly the same observations. These are unit checks, not predictions.
    """
    import pilot_check145 as sample
    import live96
    from request139 import HERE, digest, read, check
    pin = 'be8152fa3e379d0ef4e6023e4de252430c373ab1327f56c865e2b60740511509'
    check(digest(HERE/'pilot_check145.json')==pin)
    old = read('pilot_check145')
    check(old==sample.score())
    counts = Counter()
    j = 0
    with live96.frozen.threadpool_limits(limits=1):
        engine = live96.Stream()
        for size in (295,598):
            for parts in (2,3):
                for trace in ((105,125,145),(115,135,155),(130,145,156)):
                    for reverse in (False,True):
                        block = sample.block(j,trace,parts,size,reverse)
                        reply = pilot.estimate(engine,block)
                        for task in block['tasks']:
                            a = Attempt(block['session'],task['task'],1,object())
                            def get(reader):
                                return at_use(a,block,reply,0,reader,clock=lambda:60_000_000)
                            unchanged = get(None)
                            check(unchanged.work=='unknown' and unchanged.phase_age_bound_ns==95_000_000)
                            counts['absent_unknown'] += 1
                            check(unchanged.phases in ((0,), ALL))
                            counts['q0' if unchanged.phases==(0,) else 'ambiguous'] += 1
                            for state in ('active','queued','finished'):
                                seen = get(lambda c:Reading(c,a,60_000_000,state))
                                check(seen.work==state and seen.phases==unchanged.phases)
                                counts[state+'_preserved'] += 1
                            stale = at_use(a,block,reply,0,lambda c:Reading(c,a,0,'active'),
                                           clock=iter((0,pilot.DUE)).__next__)
                            check(stale.work_reason==stale.phase_reason=='expired')
                            counts['expired_both'] += 1
                            fresh = at_use(a,block,reply,0,lambda c:Reading(c,a,pilot.DUE,'active'),
                                           clock=lambda:pilot.DUE)
                            check(fresh.work=='active' and fresh.phase_reason=='expired')
                            counts['fresh_work_only'] += 1
                            for field,other in (('task',next(t['task'] for t in block['tasks']
                                                            if t['task']!=a.task)),
                                                ('session','other0000000'),('token',object()),('version',2)):
                                wrong = a._replace(**{field:other})
                                seen = get(lambda c:Reading(c,wrong,60_000_000,'active'))
                                check(seen.work=='unknown' and seen.phases==unchanged.phases)
                                counts[field+'_rejected'] += 1
                        j += 1
    check(j==old['n']==24 and counts['absent_unknown']==48)
    return dict(synthetic=True, measured_receiver_status=False, phase_accuracy=None,
                source_sha256=pin,blocks=j,tasks=2*j,controls=counts)


if __name__=='__main__':
    from request139 import save
    save('pilot_state146',audit(),sys.argv[1:])
