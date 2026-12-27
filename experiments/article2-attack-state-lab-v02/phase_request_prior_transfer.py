"""Passive experiment with an independent completion of an earlier transfer.

The adapter joins unique upstream, flow and receiving-service records before
supplying a witness. One instance per fixed pair of task revisions. Witnesses
belong to the group being closed. They never qualify their own prediction.
This is a hypothesis about earlier work, not authorization or proof of intent.
"""
from typing import NamedTuple

from phase_request_confirmed_span import RecoveredPace
from phase_request_handler_history import FORWARD
from phase_request_task_intake import Task, valid_job, key
from phase_request_two_lines import GAP

CROSS = 1 << 4
AMBIGUOUS = 1 | CROSS | (1 << 5)


class Transfer(NamedTuple):
    request: str
    task: Task
    observed: int


def eligible(q, job):
    return (q.kind == FORWARD and q.method == "POST"
            and q.claim == q.endpoint == job)


def accepted(witnesses, pending, lanes, jobs, at, receipts):
    """Update only the lines in this group. Missing and duplicate evidence expires."""
    matched = [None, None]
    if type(witnesses) is tuple and len(witnesses) <= len(pending):
        by_id = {}
        for w in witnesses:
            if (type(w) is not Transfer or not key(w.request)
                    or not valid_job(w.task) or type(w.observed) is not int):
                return matched
            by_id[w.request] = w if w.request not in by_id else None
        for q, lane, receipt in zip(pending, lanes, receipts, strict=True):
            w = by_id.get(q.request)
            if (w is not None and w.observed == at and w.task == jobs[lane]
                    and lanes.count(lane) == 1 and eligible(q, w.task)
                    and receipt[1] is not None and 200 <= receipt[1] < 300):
                matched[lane] = at
    return matched


class PriorTransfer(RecoveredPace):
    """Refine only the exploratory output, retaining the fixed comparison."""

    def __init__(self, model, jobs, capacity=64):
        super().__init__(model, jobs, capacity)
        self.previous = [None, None]

    def close(self, group, witnesses=()):
        pending, lanes = self.pending, self.fast_lanes
        valid = super().close(group)
        if not valid or lanes is None:
            self.previous = [None, None]
        elif not witnesses:
            for lane in lanes:
                self.previous[lane] = None
        else:
            matched = accepted(witnesses, pending, lanes, self.jobs, self.tick, group)
            for lane in lanes:
                self.previous[lane] = matched[lane]
        return valid

    def issue_at(self, at, group, proof, sample, *, sent, decision):
        answers = super().issue_at(at, group, proof, sample, sent=sent, decision=decision)
        lanes = self.fast_lanes
        if self.reason or lanes is None or self.previous == [None, None]:
            return answers
        replacements = None
        for i, (q, lane, pair) in enumerate(zip(group, lanes, answers, strict=True)):
            if pair[0] != AMBIGUOUS:
                continue
            stamp = self.previous[lane]
            if (stamp is not None and 0 < at - stamp <= GAP
                    and lanes.count(lane) == 1 and eligible(q, self.jobs[lane])):
                if replacements is None:
                    replacements = list(answers)
                replacements[i] = (CROSS, pair[1])
        return answers if replacements is None else tuple(replacements)
