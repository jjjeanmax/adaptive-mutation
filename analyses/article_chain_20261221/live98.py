"""Passive transport for the live96 control. The model and BLIND84 stay frozen.

There is a request every 200 ms. Only a pending request can have a decision
on the following 50 ms tick. Health updates and pending notices are not
replies to be counted. A decision can itself be uncertain. Keep the original
worker record for scoring, and record actual receipt independently.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live96
from adaptive95 import ALL, DUE, FIRST, STEP
from phase_replay.blind_windows import key, pack, parse, require


def envelope(reply, final):
    """Keep live96 evidence and separate a health report from a terminal reply."""
    request = reply['request_ns']
    if request % FIRST:
        # live96 also reports missing_source between requests. It has no
        # pending request here, otherwise request would be on the main grid.
        require(reply['reason'] in ('between_requests', 'missing_source'))
        return dict(reply, kind='status', decision=False, final=final,
                    request_ns=None, deadline_ns=None, possible=list(ALL))
    pending = reply['reason'] == 'pending'
    return dict(reply, kind='pending' if pending else 'decision',
                decision=not pending, final=final)


class Stream(live96.Stream):
    """One block, one independent model history per (session, task)."""
    def update(self, row):
        return envelope(super().update(row), row['final'])


def at_receiver(response, received_ns):
    """Apply the original request's inclusive deadline and exclusive record end.

    The receiving clock must share the task origin. This checks timing only.
    A phase can change before receipt even when the deadline was met.
    """
    tick, cut = response['tick'], response['cut_ns']
    request, deadline = response['request_ns'], response['deadline_ns']
    kind, reason = response['kind'], response['reason']
    possible = response['possible']
    require(type(tick) is int and 4 <= tick <= 40_000_000 and
            type(cut) is int and cut == tick * STEP and
            type(received_ns) is int and received_ns >= cut)
    require(type(response['final']) is bool and response['decision'] is (kind == 'decision'))
    require(response['source_status'] in ('observed', 'empty_window', 'missing_source', 'recovering'))
    require(type(possible) is list and all(type(q) is int and q in ALL for q in possible))
    require(all(type(response[k]) is int and 0 <= response[k] <= 6 for k in ('current', 'interval')))
    require((reason == 'missing_source') == (response['source_status'] == 'missing_source'))
    if kind == 'status':
        require(cut % FIRST != 0 and request is None and deadline is None and
                reason in ('between_requests', 'missing_source') and possible == list(ALL))
    else:
        require(type(request) is int and request >= FIRST and request % FIRST == 0 and
                type(deadline) is int and deadline == request + DUE)
        if kind == 'pending':
            require(reason == 'pending' and request == cut and not response['final'])
        else:
            require(kind == 'decision')
            if cut == request:
                require(reason in ('immediate', 'no_followup', 'missing_source'))
                require(reason != 'no_followup' or response['final'])
            else:
                require(cut == request + STEP and
                        reason in ('refreshed', 'uncertain', 'missing_source'))
        if reason in ('immediate', 'refreshed'):
            require(response['source_status'] == 'observed' and possible == [response['current']])
            require(reason != 'immediate' or response['interval'] == response['current'])
        else:
            require(possible == list(ALL))
    result = dict(response, received_ns=received_ns)
    if response['decision']:
        if response['final']:
            result.update(reason='observation_ended', possible=list(ALL))
        elif received_ns > deadline:
            result.update(reason='overdue', possible=list(ALL))
    return result


class Receiver:
    """Ignore duplicates and stale replies per task, including after closure.

    A healthy status alone does not supersede a decision. A reported outage
    invalidates replies from before that outage. No phase label is needed.
    """
    def __init__(self):
        self._last = {}

    def update(self, response, received_ns):
        ids = key(response)
        result = at_receiver(response, received_ns)
        last, closed, floor = self._last.get(ids, (0, False, 0))
        require(received_ns >= last)
        cut = response['cut_ns']
        if closed or cut < floor:
            result.update(kind='status', decision=False, reason='superseded',
                          request_ns=None, deadline_ns=None, possible=list(ALL))
        elif (response['kind'] != 'status' or
              response['source_status'] in ('missing_source', 'recovering')):
            # A recovery notice proves an interruption even if its first
            # missing-source message was lost before reaching the receiver.
            floor = cut + STEP
        self._last[ids] = received_ns, closed or response['final'], floor
        return result


def serve(src, dest):
    engine = Stream()
    for line in src:
        try:
            require(line.endswith(b'\n'))
            response = engine.update(parse(line))
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            # Resubmit this tick. Invalid input never counts as a decision.
            response = dict(kind='invalid', decision=False, reason='invalid_record',
                            request_ns=None, deadline_ns=None, possible=list(ALL))
        dest.write(pack(response))
        dest.flush()
    if engine.active:
        raise ValueError('incomplete input block')


if __name__ == '__main__':
    with live96.frozen.threadpool_limits(limits=1):
        serve(sys.stdin.buffer, sys.stdout.buffer)
