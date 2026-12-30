"""Shadow-only local attribution for a finite set of concurrent, isolated jobs.

A process-owned registration maps a *live* OS thread and its invocation to
a candidate. This is not valid on unregistered thread pools, for a second
task on the same invocation or after a restart. No authorization outputs.
"""
from dataclasses import dataclass
import os
import threading
from time import perf_counter_ns

from .evaluate import names, natural, require
from .relation import PHASES


@dataclass(frozen=True)
class Invocation:
    pid: int
    tid: int
    started: int
    thread: object


def current_invocation():
    return Invocation(os.getpid(), threading.get_native_id(), perf_counter_ns(),
                      threading.current_thread())


@dataclass(frozen=True)
class Claim:
    invocation: Invocation
    root: str
    ticket: str | None
    case: str | None


@dataclass(frozen=True)
class TaskMap:
    token: str
    ready: int
    expires: int
    jobs: tuple

    def __post_init__(self):
        require(names([self.token]) and natural(self.ready) and natural(self.expires)
                and self.expires>self.ready and type(self.jobs) is tuple and len(self.jobs)>1
                and all(type(x) is Claim and type(x.invocation) is Invocation for x in self.jobs)
                and names([x.root for x in self.jobs]),'invalid registration')
        ids = set()
        for job in self.jobs:
            inv = job.invocation
            require(natural(inv.pid) and inv.pid==os.getpid() and natural(inv.tid)
                    and natural(inv.started) and inv.started<self.ready
                    and isinstance(inv.thread, threading.Thread)
                    and inv.thread.native_id==inv.tid and inv.thread.is_alive()
                    and inv.tid not in ids, 'overlap or dead worker')
            require((job.ticket is None or names([job.ticket]))
                    and (job.case is None or names([job.case]))
                    and (job.ticket is None or job.case is None),'contradictory claims')
            ids.add(inv.tid)

    def local(self,token,start):
        if (self.token!=token or not natural(start) or not self.ready<start<=perf_counter_ns()
                or perf_counter_ns()>=self.expires):
            return None
        thread = threading.current_thread()
        return next((job.root for job in self.jobs if job.invocation.thread is thread
                     and job.invocation.tid==threading.get_native_id()
                     and job.invocation.pid==os.getpid()),None)


def feasible(roots,local,worker,inlet):
    """Three explicit assumptions. Remote channels form one failure domain.

    In one_group at most one group can have an arbitrary wrong value. An
    absent observation imposes no constraint. The two other policies have
    a positive local-witness requirement, with and without remote support.
    """
    remote = tuple(r for r in (worker,inlet) if r is not None)
    if any(v not in roots for v in remote) or local is not None and local not in roots:
        return (roots,roots,roots)
    trusted = (local,) if local is not None else roots
    supported = trusted if local in remote else roots
    robust = tuple(r for r in roots if local in (None,r) or all(v==r for v in remote))
    return trusted,supported,robust or roots


def interpret_use(zone, field, response, evidence):
    """One local service, one claim per invocation. No intended operation code."""
    if zone=='edge' and field=='items' and type(response) is tuple and names(list(response)) and response:
        return 'q1'
    if zone=='inside' and field=='access' and type(response) is bool:
        return 'q2'
    if zone=='other' and field=='channel' and names([response]):
        return 'q4'
    if (zone=='inside' and field=='content' and type(evidence) is tuple
            and len(evidence)==4 and type(response) is tuple and len(response)==2
            and names(list(response))):
        key,body = response
        seen,hit,stored,used = evidence
        if key!=body and seen==key and names([hit]) and hit==used and stored is None:
            return 'q3'
        if key!=body and seen==body and names([stored]) and stored==used and hit is None:
            return 'q5'
    return None


def predict(registry, token, start, worker, inlet, visible, use):
    """Local source availability is provided by the source, never a truth label."""
    if (type(registry) is not TaskMap or registry.token!=token or not natural(start)
            or not registry.ready<start<=perf_counter_ns() or perf_counter_ns()>=registry.expires):
        return (PHASES,)*3
    local = registry.local(token,start) if visible is True else None
    kinds = {j.root: ('routine' if j.ticket else 'incident' if j.case else None)
             for j in registry.jobs}
    opt = feasible(tuple(kinds),local,worker,inlet)
    mech = interpret_use(*use) if type(use) is tuple and len(use)==4 else None
    def resolve(group):
        roles = {kinds[r] for r in group}
        if None in roles:
            return PHASES
        if roles=={'routine'}:
            return ('q0',)
        if roles=={'incident'}:
            return (mech,) if mech else PHASES[1:]
        return ('q0',mech) if mech else PHASES
    result = tuple(resolve(group) for group in opt)
    return result if perf_counter_ns()<registry.expires else (PHASES,)*3
