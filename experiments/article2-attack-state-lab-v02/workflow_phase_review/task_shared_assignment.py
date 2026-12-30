"""Passive joint task attribution on one trusted, single-use reservation batch.

The caller, not this solver, authenticates the catalogue, receipt times and
actual endpoint bindings. Never pass retrospective intervals or truth labels.
The catalogue and execution mirror are outside the channel fault budget.
One journal per authority lifetime is required across batches.
"""
from dataclasses import dataclass

from .evaluate import binding, names, natural, require
from .task_assignment import verified
from .task_cohort import Cohort
from .task_injections import project
from .task_lineage import PARENTS
from .task_replay import distinct_sources


CHANNELS = ('scheduler', 'recipient', 'worker')
SINGLE = tuple((name,) for name in CHANNELS)
DEPENDENT = (('scheduler', 'recipient'), ('worker',))
PROFILE = 'Lab02-joint-reservations-shadow/1'


@dataclass(frozen=True)
class Slot:
    name: str
    ticket: str | None
    case: str | None


@dataclass(frozen=True)
class Job:
    key: tuple
    token: str
    version: int
    receiver: str  # Unique receipt for one destination reservation.


@dataclass(frozen=True)
class Book:
    batch: str
    resource: str
    revision: str
    received: int
    slots: tuple
    jobs: tuple
    complete: bool


@dataclass(frozen=True)
class Channel:
    source: str
    batch: str
    resource: str
    revision: str
    received: int
    # (Job, tuple of admissible slot identities), omissions mean unknown.
    rows: tuple


@dataclass(frozen=True)
class Use:
    """Independent observation of the exact reservation consumed for this call."""
    job: Job
    batch: str
    resource: str
    revision: str
    used: int
    received: int


def _check_job(job, scope):
    require(type(job) is Job and type(job.key) is tuple and len(job.key) == 6
            and all(type(x) is str and x.strip() for x in job.key)
            and job.key[3] == scope and names([job.token, job.receiver])
            and natural(job.version) and job.version > 0, 'bad job')


def _same(book, view):
    return ((book.batch, book.resource, book.revision) ==
            (view.batch, view.resource, view.revision))


def _catalogue(book):
    require(type(book) is Book and names([book.batch])
            and names([book.resource]) and names([book.revision])
            and natural(book.received), 'invalid book')
    require(type(book.slots) is tuple and type(book.jobs) is tuple
            and 0 < len(book.jobs) <= len(book.slots) <= 128, 'invalid batch size')
    for s in book.slots:
        require(type(s) is Slot and names([s.name]) and (s.ticket is None) != (s.case is None)
                and names([s.ticket if s.case is None else s.case]), 'missing positive record')
    require(names([s.name for s in book.slots]), 'duplicate slot')
    for job in book.jobs:
        _check_job(job, book.resource)
    require(len({j.key for j in book.jobs}) == len(book.jobs)
            and len({j.key[4] for j in book.jobs}) == 1
            and names([j.token for j in book.jobs]) and names([j.receiver for j in book.jobs]),
            'ambiguous operations')


def constraints(book, channels, cutoff, ttl, domains=SINGLE):
    """Build worlds before first service use. Freshness uses local registration."""
    _catalogue(book)
    require(book.complete is True and natural(ttl) and ttl and natural(cutoff)
            and book.received < cutoff < book.received + ttl, 'late or incomplete book')
    require(domains in (SINGLE, DEPENDENT) and type(channels) is tuple
            and len(channels) <= len(CHANNELS), 'invalid channel model')
    universe = frozenset(s.name for s in book.slots)
    all_jobs = set(book.jobs)
    reports = {}
    for view in channels:
        require(type(view) is Channel and _same(book, view)
                and view.source in CHANNELS and view.source not in reports
                and natural(view.received) and book.received <= view.received < cutoff
                and type(view.rows) is tuple, 'bad or duplicate channel')
        observed = reports[view.source] = {}
        for pair in view.rows:
            require(type(pair) is tuple and len(pair) == 2, 'invalid entry')
            job, choices = pair
            _check_job(job, book.resource)
            require(job in all_jobs and job not in observed and type(choices) is tuple
                    and choices and names(list(choices)) and set(choices) <= universe, 'invalid choices')
            observed[job] = frozenset(choices)
    return tuple(tuple(universe.intersection(*(report.get(job, universe)
                       for source, report in reports.items() if source not in failed))
                       for job in book.jobs) for failed in domains)


def roles(book, worlds, rule='shared'):
    """Only roles, never a service mechanism or a claimed attack phase."""
    allowed = project(worlds, rule)
    if not allowed:
        return {}
    orders = {s.name for s in book.slots if s.ticket is not None}
    return {j.key: ('ticket' if row <= orders else 'case')
            for j, row in zip(book.jobs, allowed, strict=True)
            if row and (row <= orders or row.isdisjoint(orders))}


class Journal:
    """Single-writer diagnostic replay guard. Keep across batches, never reset per request."""

    def __init__(self):
        self.used = set()

    def claim(self, book):
        identities = ({('batch', book.batch)} | {('slot', s.name) for s in book.slots}
                      | {('token', j.token) for j in book.jobs}
                      | {('receiver', j.receiver) for j in book.jobs}
                      | {('job', j.key, j.version) for j in book.jobs})
        fresh = self.used.isdisjoint(identities)
        self.used.update(identities)
        return fresh


class AssignmentCohort(Cohort):
    """Refine only the existing unclassified pair after all cohort vetoes."""

    def __init__(self, keys, sources, journal, ttl, *, domains=SINGLE, rule='shared'):
        super().__init__(keys, sources)
        require(type(journal) is Journal and natural(ttl) and ttl > 0
                and domains in (SINGLE, DEPENDENT) and rule in ('separate', 'mixed', 'shared')
                and distinct_sources([*sources, *CHANNELS, 'catalogue', 'use-mirror']),
                'bad assignment setup')
        self.journal, self.ttl, self.domains, self.rule = journal, ttl, domains, rule
        self._eligible = {}

    def _finalize(self, key, tick, observer, row):
        answer = super()._finalize(key, tick, observer, row)
        frames = observer.services.latest
        if (row.get('lineage_status') == 'unlinked' and row.get('service_status') == 'matched'
                and row.get('work_evidence_used') and verified(row)
                and not any(frames[k].frame.rows for k in PARENTS)
                and len(row['phases']) == 2 and row['phases'][0] == 'q0'):
            a = row['operation_binding']
            receipt = observer.serial.receipts[a['operation_version']]
            expires = min(observer.register.latest.end_ns, receipt.end_ns, observer.queue.end,
                          *(f.end_ns for f in frames.values()))
            self._eligible[key] = (a['operation_id'], a['operation_version'], a['asof_ns'],
                                   receipt.start_ns, expires)
        return answer

    def estimate(self, tick, parsed, book, channels, cutoff, uses, *, error=None):
        """One joint decision for a closed batch. Every operation must actually run."""
        self._eligible.clear()
        due = tuple(self.observers)
        answers = super().cut(tick, due, parsed, error)
        for out in answers:
            out.update(observer_profile=PROFILE, assignment='unconfirmed',
                       assignment_rule=self.rule, assignment_domains=self.domains,
                       assignment_applied=False, assignment_status='invalid_batch',
                       automatic_defender_action_authorized=False)
        try:
            _catalogue(book)
            fresh = self.journal.claim(book)
            worlds = constraints(book, channels, cutoff, self.ttl, self.domains)
            for out in answers:
                out['assignment_status'] = 'execution_not_confirmed'
            require(fresh and cutoff < tick < book.received + self.ttl
                    and type(uses) is tuple and len(uses) == len(due)
                    and set(due) == {j.key for j in book.jobs}, 'invalid execution batch')
            witnessed = {}
            for use in uses:
                require(type(use) is Use and _same(book, use) and natural(use.received)
                        and natural(use.used) and cutoff <= use.used <= use.received < tick, 'execution receipt expired')
                _check_job(use.job, book.resource)
                require(use.job.key not in witnessed, 'multiple uses')
                witnessed[use.job.key] = use
            ends = [book.received + self.ttl]
            for job in book.jobs:
                use = witnessed[job.key]
                token, version, start, observed, expires = self._eligible[job.key]
                require(job == use.job and (token, version) == (job.token, job.version)
                        and cutoff <= start <= use.used <= observed < tick < expires,
                        'mismatched operation or version')
                ends.append(expires)
            for out in answers:
                out['assignment_status'] = 'observer_veto'
            require(tuple(binding(out, task_bound=True) for out in answers) == due
                    and all(len(out['phases']) == 2 and out['phases'][0] == 'q0'
                        and not out['conflicts'] for out in answers), 'prior veto')
            feasible = project(worlds) is not None
            supported = roles(book, worlds, self.rule)
        except (ValueError, KeyError, TypeError):
            return answers
        refs = sorted({ref for out in answers for ref in out['evidence_ids']})
        for key, out in zip(due, answers, strict=True):
            out['assignment_status'] = 'feasible' if feasible else 'infeasible_shared'
            if key in supported:
                phase = out['phases'][int(supported[key] == 'case')]
                out.update(phases=[phase], valid_until_ns=min(ends), reason='joint_reservation',
                           assignment=supported[key], batch=book.batch, evidence_ids=refs,
                           assignment_applied=True,
                           assignment_sources=sorted(c.source for c in channels))
        return answers
