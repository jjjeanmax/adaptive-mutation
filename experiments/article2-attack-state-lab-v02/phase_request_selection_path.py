"""Passive inference on four observed queue requests from isolated replicas.

Only for a closed family of numerical selection rules. No output denotes
authorization, incident, autonomy, q0, or any of the five incident phases.
Inputs must have been bound and validated by the observer.
"""
from typing import NamedTuple

UNKNOWN = 'unknown'


class Request(NamedTuple):
    task: int
    generation: int
    data_swap: int
    queue_swap: int
    section: int


class Observation(NamedTuple):
    task: int
    generation: int
    path: str
    diagonal: str


def valid(value):
    return type(value) is int and value >= 0


def infer(task, generation, separated, messages):
    """Report controlled influence on the probed input pair only."""
    empty = Observation(task, generation, UNKNOWN, UNKNOWN)
    if not valid(task) or not valid(generation) or separated is not True:
        return empty
    grid = {}
    for msg in messages:
        if (type(msg) is not Request or not all(valid(k) for k in msg)
                or msg.task != task or msg.generation != generation
                or max(msg[2:]) > 1 or msg[2:4] in grid):
            return empty
        grid[msg[2:4]] = msg.section
    if len(grid)!=4:
        return empty
    a,b,c,d = (grid[row] for row in ((0,0),(0,1),(1,0),(1,1)))
    data = a!=c or b!=d
    pending = a!=b or c!=d
    path = (('joint' if data else 'queue') if pending
            else ('direct' if data else 'fixed'))
    return Observation(task,generation,path,'changed' if a!=d else 'same')


def at_use(observation, task, generation):
    if (type(observation) is Observation and valid(task) and valid(generation)
            and observation.task==task and observation.generation==generation):
        return observation.path
    return UNKNOWN
