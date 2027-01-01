"""Passive two-client estimates with non-transferable and shared sessions.

A service-side placement must refer to the current, one-use delivery object.
A task, a session and a return channel are distinct objects. No grade or role
is accepted as input. Use one instance per pair of serial client streams.
"""
from typing import NamedTuple

from phase_line_completion413 import Completion
from phase_line_family413 import Tracker, variants

NAMES = ('agree', 'private', 'previous', 'placed', 'gap', 'all_calls')
MODES = ('full', 'loss')


class Waiting:
    """The return path is created by the client, not restored from the notice."""
    __slots__ = ('channel','generation','reply','used')

    def __init__(self, channel, generation, reply):
        self.channel = channel
        self.generation = generation
        self.reply = reply
        self.used = False


class Place(NamedTuple):
    generation: int
    session: object
    channel: object
    delivery: object


def choose(masks, lane):
    if lane is None or not all(masks):
        return masks
    return (0, masks[1]) if lane else (masks[0], 0)


class Registration:
    """One linearized submission, one consumer. A lost notice cannot be reused."""
    def __init__(self, channels):
        if (type(channels) is not tuple or len(channels)!=2
                or channels[0] is channels[1] or any(s is None for s in channels)):
            raise ValueError('distinct channels required')
        self.channels = channels
        self.last = 0

    def lookup(self, seq, session, waiting, notice):
        if type(seq) is not int or seq!=self.last+1:
            raise ValueError('missing or repeated admission')
        self.last = seq
        if (type(waiting) is not Waiting or waiting.used or waiting.reply is None
                or type(waiting.generation) is not int or waiting.generation!=seq):
            return None
        waiting.used = True
        if (type(notice) is not Place or type(notice.generation) is not int
                or notice.generation!=seq or session is None
                or notice.channel is not waiting.channel
                or notice.session is not session or notice.delivery is not waiting):
            return None
        return next((i for i,c in enumerate(self.channels) if c is notice.channel),None)


class Observer:
    """Make every estimate before observing this call's result.

    Only completed returns update the two histories. Eligibility of use of a
    previous session is observed, never inferred from the next outcome.
    """
    def __init__(self, kernel, graphs, channels):
        self.placement = Registration(channels)
        self.streams = [Completion(kernel,timed=False) for _ in MODES]
        for s in self.streams:
            s.profiles = Tracker(graphs), Tracker(graphs)
        self.held = [None,None]
        self.common = self.prev = self.pending = None
        self.step = 0

    def issue(self, method, op, private, shared, waiting, notice, skip=False):
        if self.pending is not None or type(skip) is not bool:
            raise ValueError('outstanding call or invalid visibility')
        self.step += 1
        seq = self.step
        offered = self.placement.lookup(seq,shared,waiting,notice)
        eligible = op in ('C','H','J','R') and private is not None
        previous = self.prev if eligible and shared is self.common and shared is not None else None
        owners = [j for j,s in enumerate(self.held) if s is private and eligible]
        personal = owners[0] if len(owners)==1 else None
        placed = offered if eligible and shared is self.common else None
        lanes = None,personal,previous,placed,None if skip else placed,offered
        result = []
        for s in self.streams:
            a = s.issue_at(seq*2,method,op)
            base = variants(a.joint,a.local,s.proposals[0],s.profiles)[2]
            result.append(tuple(choose(base,j) for j in lanes))
        self.pending = op,private,shared
        return tuple(result)

    def returned(self, lane, code, new_session, shared, hide):
        if (self.pending is None or type(lane) is not int or lane not in (0,1)
                or type(hide) is not bool):
            raise ValueError('no matching call')
        op,private,common = self.pending
        if op=='O' and code==200:
            if new_session is None or shared is None:
                raise ValueError('missing opened session')
            self.held[lane] = new_session
            self.common = shared
            self.prev = lane
        elif new_session is not None:
            raise ValueError('unexpected new session')
        elif op in ('G','O'):
            self.held[lane] = None
        elif private is not None and common is self.common and common is not None:
            self.prev = lane
        for k,s in enumerate(self.streams):
            visible = None if k and hide else code
            s.observe(visible)
            s.returned(2*self.step+1,lane,visible)
        self.pending = None
