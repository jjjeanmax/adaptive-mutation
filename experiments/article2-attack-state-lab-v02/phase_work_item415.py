"""Observation of a work item's assignee, with explicit loss of binding.

One observer per project, task and observer stream. These are workflow
roles only. No role, even with a subsequent review, assigns a threat phase.
"""
from dataclasses import dataclass
from enum import Enum, auto


class Change(Enum):
    TAKE = auto()
    RENEW = auto()
    RELEASE = auto()
    GAP = auto()


@dataclass(frozen=True)
class Assignment:
    worker: int
    role: str

    def __post_init__(self):
        if type(self.worker) is not int or self.worker < 0:
            raise ValueError("unrecognised principal")
        if self.role not in ("mapping", "validation"):
            raise ValueError("unrecognised role")


class WorkItem:
    """Track only events observable before the next outcome.

    Reassignment supersedes the old holder. An extension alone cannot
    re-establish custody. A missing take or a disagreement revokes the
    binding. Loss invisible to the channel remains possible.
    """
    def __init__(self):
        self._active = None

    @property
    def prediction(self):
        return self._active

    def observe(self, change, assignment=None):
        if change is Change.GAP or change is Change.RELEASE:
            self._active = None
        elif not isinstance(assignment, Assignment):
            self._active = None
            raise ValueError("take or renewal requires a valid binding")
        elif change is Change.TAKE:
            self._active = assignment
        elif change is Change.RENEW:
            if self._active != assignment:
                self._active = None
        else:
            self._active = None
            raise ValueError("unknown change")
