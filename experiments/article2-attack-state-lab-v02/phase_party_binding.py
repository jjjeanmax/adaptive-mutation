"""Passive evaluation of one numeric consumer. No execution or incident verdict.

Three authenticated adapters provide a task instruction, the object's policy
and the consumer's materialised routing plan. An independent snapshot at the
consumer provides the current revision of each. A new task, object version,
consumer, or attempt must get a new key. Revisions never roll back or repeat.
The calling adapter must capture all records on the same monotonic clock.
"""
from typing import NamedTuple

import phase_request_information as info
from phase_party_scope import WITHIN, OVER, UNKNOWN


class Witness(NamedTuple):
    role: str
    revision: int
    complete: bool
    observation: info.Observation  # immutable tuple of (field index, party) pairs


class Snapshot(NamedTuple):
    key: tuple  # session, task, attempt, operation, object, version, consumer
    revisions: tuple  # instruction, owner, routing
    instruction: Witness
    owner: Witness
    routing: Witness


class Report(NamedTuple):
    instruction: int = UNKNOWN
    owner: int = UNKNOWN
    compatible: int = info.ALL
    until: int = 0


EMPTY = Report()
ROLES = ('instruction', 'owner', 'routing')
MAX_ID = 2**63 - 1


def _check(snapshot, cut):
    if (type(snapshot) is not Snapshot or type(cut) is not int
            or not info._ints(snapshot.key, 7, 1, MAX_ID)
            or not info._ints(snapshot.revisions, 3, 1, MAX_ID)):
        return False
    for doc, role, serial in zip(snapshot[2:], ROLES, snapshot.revisions):
        if (type(doc) is not Witness or type(doc.role) is not str or doc.role != role
                or type(doc.revision) is not int or doc.revision != serial
                or type(doc.complete) is not bool
                or not info._valid(doc.observation, snapshot.key, cut)):
            return False
        edges = doc.observation.data
        if (not all(info._ints(edge, 2, 0, MAX_ID) and edge[0] < 5
                    and edge[1] > 0 for edge in edges)
                or len(set(edges)) != len(edges)):
            return False
    return True


def _compare(actual, complete, expected):
    if not expected.complete:
        return UNKNOWN
    if not actual.issubset(expected.observation.data):
        return OVER
    return WITHIN if complete else UNKNOWN


def assess(snapshot, field, start, cut, *, teaching=False):
    """Field is the single observed input index, never a scenario label.

    The optional teaching contract is only for a closed numeric exercise
    with three functional categories. No mapping to a real incident.
    """
    if (type(start) is not int or type(cut) is not int
            or not 0 <= start < cut < start + info.MAX_AGE
            or type(field) is not int or not 0 <= field < 5
            or type(teaching) is not bool or not _check(snapshot, cut)):
        return EMPTY
    route = snapshot.routing
    actual = frozenset(route.observation.data)
    if not actual or any(i != field for i, _ in actual):
        return EMPTY
    instruction = _compare(actual, route.complete, snapshot.instruction)
    owner = _compare(actual, route.complete, snapshot.owner)
    compatible = info.ALL
    if teaching:
        if OVER in (instruction, owner):
            compatible = info.CATEGORIES[1 if field < 2 else 2]
        elif instruction == owner == WITHIN:
            compatible = info.CATEGORIES[0]
    until = min(start + info.MAX_AGE, *(d.observation.end for d in snapshot[2:]))
    return Report(instruction, owner, compatible, until)


def at_use(answer, prior, present, field, start, cut, emitted, received, now, *,
           teaching=False):
    """Evaluate only while original inputs including the field remain current.

    The field must be derived afresh from an unchanged bound numeric plan.
    The revision read at use must include any plan changes, including ABA.
    """
    if (type(answer) is not Report
            or not info._ints((start, cut, emitted, received, now, answer.until),
                              6, 0, MAX_ID)
            or not start < cut < emitted < received < now < answer.until
            or not _check(prior, cut) or not _check(present, cut)
            or prior != present):
        return EMPTY
    recomputed = assess(present, field, start, cut, teaching=teaching)
    return recomputed if recomputed == answer else EMPTY


def bind_numeric(snapshot, totals, inputs, start, cut):
    """Derive the field from the real plan, never from who should receive it.

    Here the route observation initially holds only numeric party ids.
    The immutable plan and route share the consumer revision. Snapshot it
    again before use and call at_use with the newly derived relation.
    """
    if (type(snapshot) is not Snapshot or type(snapshot.routing) is not Witness
            or type(cut) is not int or not info._valid(snapshot.routing.observation,
                                                       snapshot.key, cut)):
        return None
    result = info.estimate(snapshot.key, start, cut, totals, inputs, None)
    if result.used is None or result.used.bit_count() != 1:
        return None
    index = result.used.bit_length() - 1
    route = snapshot.routing
    obs = route.observation
    linked = obs._replace(data=tuple((index, p) for p in obs.data),
                          end=min(obs.end, totals.end, inputs.end))
    bound = snapshot._replace(routing=route._replace(observation=linked))
    return (bound, index) if _check(bound, cut) else None
