"""Defensive comparison of assignment and a separate worker launch observation."""
from typing import NamedTuple
from phase_task_allocation import Allocation, Task, assigned, Prediction
from phase_request_history import key


class Launch(NamedTuple):
    task: Task
    areas: frozenset
    recorded: int
    received: int | None


def reconcile(task, source, copy, launch, *, at, margin=0):
    """Declaration and actual launch have common causes. No majority vote.

    This call occurs at the prospective observation cut. The caller must
    establish a single launch, the task binding, source clocks and revision.
    The second output uses only the worker. The third requires agreement.
    """
    base = assigned(task,source,copy,at=at,margin=margin)
    empty = frozenset()
    def unknown(reason):
        return Prediction(empty,empty,reason)
    if (type(task) is not Task or not all(map(key,task)) or
            type(at) is not int or at<0 or type(margin) is not int or margin<0 or
            type(launch) is not Launch or type(launch.task) is not Task or launch.task!=task or
            type(launch.areas) is not frozenset or not launch.areas or not all(map(key,launch.areas)) or
            type(launch.recorded) is not int or launch.recorded<0 or
            launch.received is not None and
            (type(launch.received) is not int or launch.received<launch.recorded)):
        obs = unknown('unbound')
    elif launch.recorded+2*margin>=at or launch.received is not None and launch.received+2*margin>=at:
        obs = unknown('late')
    elif launch.received is None:
        obs = Prediction(launch.areas,empty,'unmeasured')
    else:
        obs = Prediction(launch.areas,launch.areas,'available')
    if not obs.conditional or not base.conditional:
        joint = unknown('incomplete')
    elif obs.conditional!=base.conditional:
        joint = unknown('conflict')
    elif not obs.available or not base.available:
        joint = Prediction(obs.conditional,empty,'unmeasured')
    else:
        joint = Prediction(obs.conditional,obs.conditional,'available')
    return base,obs,joint
