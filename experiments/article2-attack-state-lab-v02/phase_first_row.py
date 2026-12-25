"""Passive observation of the first actual transform, scoped to one invocation.

Task attribution and effect classification are separate. A match with a
reservation is not proof of benign intent. The deliberately closed six-way
interpretation is only available to the controlled receiver exercise.
"""
from typing import NamedTuple

from phase_handoff import ALL, DUE_NS, Invocation, valid, time_ok, _key, _recipient


class Assignment(NamedTuple):
    key: Invocation
    version: str
    recipient: int
    available: int


class Effect(NamedTuple):
    receiver: int
    fields: int
    kind: int
    start: int
    observed: int


class Estimates(NamedTuple):
    full: tuple = ALL
    shape: tuple = ALL


class Reading(NamedTuple):
    estimates: Estimates
    reason: str


def _assignment(a):
    return (type(a) is Assignment and _key(a.key) and valid(a.version)
            and _recipient(a.recipient) and time_ok(a.available))


# The two implementations expose different reads. All mechanisms permit
# eager unpacking of the input (mask 3). No read mask proves a phase outside
# the registered exercise.
BY_TYPE = {1:(1,), 2:(2,3), 3:(4,), 4:(5,)}
BY_FIELDS = {0:(4,), 1:(1,3), 2:(2,5), 3:ALL[1:]}


def _compile(recipient):
    answers = {}
    for kind, by_type in BY_TYPE.items():
        for fields, permitted in BY_FIELDS.items():
            narrowed = tuple(k for k in by_type if k in permitted)
            if narrowed:
                for destination in range(3):
                    answers[destination, fields, kind] = (
                        Estimates((0,), (0,)) if destination == recipient
                        else Estimates(narrowed, by_type))
    return answers


class FirstRow:
    """One pre-enrolled observer, one call, one local receipt, no renewal.

    At registration only the owner assignment is known. A separately
    acquired executor record travels with the effect. All times are on
    one monotonic clock. The consumer must check liveness independently
    before any protective use. No message means no singleton.
    """
    def __init__(self, registration, *, exercise=False):
        self.registration = registration if _assignment(registration) else None
        self.table = (_compile(registration.recipient)
                      if exercise is True and self.registration else {})
        self.consumed = False

    def observe(self, actual, effect, received, *, complete):
        if self.consumed:
            return Reading(Estimates(), 'spent')
        self.consumed = True
        prior = self.registration
        if not (complete is True and prior and _assignment(actual)
                and actual.key == prior.key and actual.version == prior.version
                and actual.recipient == prior.recipient):
            return Reading(Estimates(), 'unverified_assignment')
        if not (type(effect) is Effect and _recipient(effect.receiver)
                and type(effect.fields) is int and type(effect.kind) is int
                and time_ok(received) and time_ok(effect.start) and time_ok(effect.observed)
                and max(prior.available, actual.available) < effect.start
                <= effect.observed <= received < effect.start + DUE_NS):
            return Reading(Estimates(), 'invalid_effect_or_time')
        match = self.table.get((effect.receiver, effect.fields, effect.kind))
        if not match:
            return Reading(Estimates(), 'unsupported')
        return Reading(match, 'exercise')

    @staticmethod
    def delivered(reading, start, received, now):
        if not (type(reading) is Reading and reading.reason == 'exercise'
                and type(reading.estimates) is Estimates
                and all(map(time_ok, (start, received, now)))
                and start <= received <= now < start + DUE_NS):
            return Estimates()
        return reading.estimates
