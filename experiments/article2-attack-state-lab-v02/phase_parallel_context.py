"""Passive context of one job among multiple tasks for the same change.

Input contract: authenticated original registrations, task-local completion
receipts and a shared local arrival clock. One observer per monitoring period.
No action, credentials, incident verdicts or task-purpose labels. An aggregate
over peer registrations is deliberately separate from completion of this job.
"""
from dataclasses import dataclass
from phase_task_completion import CompletionObserver, Task


def _integer(i):
    return type(i) is int and i>0


def _label(s):
    return type(s) is str and 0<len(s)<=512 and bool(s.strip())


def _clock(t):
    if type(t) is not int or t<0:
        raise ValueError('timestamp')


@dataclass(frozen=True)
class Change:
    target: int
    source: int | None
    actor: int | None
    event: str | None
    branch: str | None
    revision: str | None

    def __post_init__(self):
        if not _integer(self.target) or any(v is not None and not _integer(v)
                                      for v in (self.source,self.actor)):
            raise ValueError('identity')
        if any(v is not None and not _label(v)
               for v in (self.event,self.branch,self.revision)):
            raise ValueError('context')

    def compare(self,other):
        pairs=((self.target,other.target),(self.source,other.source),
               (self.actor,other.actor),(self.event,other.event),
               (self.branch,other.branch),(self.revision,other.revision))
        if any(a!=b for a,b in pairs if a is not None and b is not None):
            return False
        return None if any(a is None or b is None for a,b in pairs) else True


@dataclass(frozen=True)
class Registration:
    run: int
    workflow: str
    change: Change
    arrived: int

    def __post_init__(self):
        _clock(self.arrived)
        if not _integer(self.run) or not _label(self.workflow) or type(self.change) is not Change:
            raise ValueError('registration')


@dataclass(frozen=True)
class Execution:
    repository: int
    run: int
    attempt: int
    job: int

    def __post_init__(self):
        if not all(_integer(v) for v in (self.repository,self.run,self.attempt,self.job)):
            raise ValueError('execution')

    def task(self):
        return Task(str(self.repository),str(self.run),str(self.attempt),
                    'job','receiver',str(self.job))


@dataclass(frozen=True)
class Finish:
    execution: Execution
    arrived: int
    success: bool

    def __post_init__(self):
        _clock(self.arrived)
        if type(self.execution) is not Execution or type(self.success) is not bool:
            raise ValueError('completion')


@dataclass(frozen=True)
class Evidence:
    exact: frozenset
    by_version: frozenset
    by_initiator: frozenset
    processes: frozenset
    uncertain: int
    local_status: str
    remaining: int


def inspect(job,mask,before,registrations,finishes,*,margin=0):
    """As-of view. A positive peer observation is not permission or a stop.

    Missing fields are never wildcards. Empty sets say nothing about unseen
    registrations. A new job requires its own enrollment and a fresh mask.
    Clocks use nanoseconds. margin bounds each local timestamp's error.
    """
    if type(job) is not Execution:
        raise ValueError('job')
    _clock(before)
    _clock(margin)
    task=job.task()
    local=CompletionObserver(task,margin_ns=margin)
    catalog={}
    for reg in registrations:
        if type(reg) is not Registration:
            raise ValueError('record')
        if reg.arrived+2*margin>=before or reg.change.target!=job.repository:
            continue
        if catalog.setdefault(reg.run,reg)!=reg:
            raise ValueError('nonunique registration')
    current=catalog.get(job.run)
    if current is None:
        raise ValueError('registration missing before decision')
    exact,revision,actor,ended=set(),set(),set(),set()
    uncertain=0
    for other in catalog.values():
        if other.workflow==current.workflow:
            continue
        a,b=current.change,other.change
        if a.revision and a.revision==b.revision:
            revision.add(other.run)
        if a.actor and a.event and (a.actor,a.event)==(b.actor,b.event):
            actor.add(other.run)
        match=a.compare(b)
        if match:
            exact.add(other.run)
        elif match is None:
            uncertain+=1
    unique={}
    for rec in finishes:
        if type(rec) is not Finish:
            raise ValueError('receipt')
        e=rec.execution
        if rec.arrived+2*margin>=before or e.repository!=job.repository:
            continue
        if unique.setdefault(e,rec)!=rec:
            raise ValueError('conflicting completion')
        # A receipt may arrive before its registration during reordering.
        # Bind only at review time, never retroactively at receipt time.
        if e.run in exact and e.attempt==1 and rec.success:
            ended.add(e)
    for rec in sorted(unique.values(),key=lambda x:x.arrived):
        local.finish(rec.execution.task(),rec.arrived,rec.arrived)
    decision=local.review(task,mask,before)
    return Evidence(frozenset(exact),frozenset(revision),frozenset(actor),
                    frozenset(catalog[k].workflow for k in exact),uncertain,
                    decision.status,decision.remaining),frozenset(ended)


class PriorPatterns:
    """Compare only with strictly earlier decisions using the same workflow."""
    def __init__(self):
        self._seen={}
        self._last=None

    def batch(self,at,samples):
        _clock(at)
        if self._last is not None and at<=self._last:
            raise ValueError('time order')
        records=tuple(samples)
        new=[]
        additions=[]
        for repository,workflow,processes in records:
            if not _integer(repository) or not _label(workflow):
                raise ValueError('comparison group')
            if processes is not None and (type(processes) is not frozenset or
                                          not all(map(_label,processes))):
                raise ValueError('observations')
            group=repository,workflow
            past=self._seen.get(group,set())
            new.append(None if processes is None or not past else
                       False if processes in past else None if None in past else True)
            additions.append((group,processes))
        for group,processes in additions:
            self._seen.setdefault(group,set()).add(processes)
        self._last=at
        return tuple(new)
