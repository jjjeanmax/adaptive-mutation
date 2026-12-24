"""Passive request policy for the retrospective ENTRY100 experiment.

Inputs are successive codes from two existing phase estimators for the same
task. Code 6 denotes a set-valued answer. No session labels or absolute
transition times enter the policy.
"""
from typing import NamedTuple

UNKNOWN = 6
MODES = ('entry4', 'entry34', 'agree', 'short')


class Output(NamedTuple):
    request: int | None
    value: int | None
    reason: str


def decide(mode, before, samples, onset):
    """before is the history *before the request*, up to four observations."""
    latest = samples[-1]
    count = len(samples)
    seen = set(samples) - {UNKNOWN}
    depth = 1 if mode == 'short' else 4
    entering = len(before) < depth or before[-depth] != latest
    target = latest == 4 or (latest == 3 and mode != 'entry4')
    if target and entering and len(seen) == 1:
        if count == 1 and onset == latest:
            return latest
        if count == 2:
            if mode == 'agree':
                if onset == latest:
                    return latest
            elif samples[0] == UNKNOWN or mode != 'entry4':
                return latest

    # Continuing or conflicting evidence follows the comparison rule from 99.
    if len(seen) > 1 and (3 in seen or 4 in seen or count == 3):
        return UNKNOWN
    if 4 in seen:
        if count < 3:
            return None
        return latest if latest == samples[-2] else UNKNOWN
    if 3 in seen:
        if count == 1:
            return None
        if count == 2:
            return 3 if latest == onset == 3 else None
        return 3 if samples[-2] == latest == 3 else UNKNOWN
    history = (before + samples[:-1])[-4:]
    back = latest == 0 and any(q in (4, 5) for q in history)
    if count == 1:
        return latest if latest == onset != UNKNOWN and not back else None
    if count == 2:
        if latest == UNKNOWN or (back and (samples[0] != 0 or onset != 0)):
            return None
        return latest
    if latest == 0 and seen == {0} and onset == UNKNOWN and set(history) <= {0, UNKNOWN}:
        return 0
    if back and samples[-2] != 0:
        return UNKNOWN
    return latest if latest == onset else UNKNOWN


class Entry:
    """One bounded state per active (session, task). Caller owns admission."""
    def __init__(self, mode='entry34'):
        if mode not in MODES:
            raise ValueError('unknown rule')
        self.mode = mode
        self.active = {}

    def update(self, key, tick, current, onset, *, final=False, available=True):
        if (type(key) != tuple or len(key) != 2 or not all(type(v) is str and v.strip() for v in key)
                or type(tick) is not int or type(final) is not bool or type(available) is not bool
                or any(type(q) is not int or q not in range(7) for q in (current, onset))):
            raise ValueError('invalid observation')
        prior, history, seq = self.active.get(key, (3, (), ()))
        if tick != prior + 1:
            raise ValueError('out of order')
        request = tick - len(seq) if seq or tick % 4 == 0 else None
        answer = None
        reason = 'between_requests'
        if not available:
            history, seq = (), ()
            answer = UNKNOWN if request is not None else None
            reason = 'missing_source'
        elif request is None:
            history = history[-3:] + (current,)
        else:
            seq += (current,)
            answer = decide(self.mode, history, seq, onset)
            if answer is None and final:
                answer, reason = UNKNOWN, 'no_followup'
            elif answer is None:
                reason = 'pending'
            elif answer == UNKNOWN:
                reason = 'uncertain'
            else:
                reason = 'immediate' if tick == request else 'refreshed'
            if answer is not None:
                history, seq = (history + seq)[-4:], ()
        if final:
            self.active.pop(key, None)
        else:
            self.active[key] = tick, history, seq
        return Output(request, answer, reason)
