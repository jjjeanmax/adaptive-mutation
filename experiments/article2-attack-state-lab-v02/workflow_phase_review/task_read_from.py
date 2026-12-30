"""Passive read-from projection for an append-only, single-object version log.

A read at snapshot s takes the latest committed version at or before s.
A committed outbox row copies ONE actually read operand. Snapshot intervals
are inclusive, ordered and may overlap. Only the data path is reconstructed.
The origin of an input is not the purpose of the current task.

The caller authenticates the closed version prefix, commit receipt and read
audit. The message id is unique across attempts of this job. Attempts are job-local. The local point
of finality is the DB commit, not proof of later delivery. No side effects.
"""
from bisect import bisect_right
from dataclasses import dataclass

from .evaluate import names, natural, require
from .task_prefix_assignment import PrefixObserver
from .task_shared_assignment import Use, _check_job

PROFILE = 'Lab02-outbox-origin-shadow/1'


@dataclass(frozen=True)
class Ledger:
    batch: str
    resource: str
    revision: str
    # (strictly increasing commit sequence, immutable version id)
    entries: tuple
    through: int
    received: int
    complete: bool


@dataclass(frozen=True)
class Commit:
    use: Use
    attempt: str
    message: str
    sequence: int
    committed: int
    received: int


@dataclass(frozen=True)
class Audit:
    commit: Commit
    # One closed interval per actual operand in nondecreasing read order.
    spans: tuple
    # Slot copied into the final outbox row, or unknown. Never a source id.
    selected: int | None
    received: int
    complete: bool


@dataclass(frozen=True)
class Projection:
    head_at_commit: str
    last_seen: str
    read_candidates: tuple
    output_candidates: tuple


def _index(entries):
    require(type(entries) is tuple and 0 < len(entries) <= 4096, 'invalid log')
    ticks, labels = [], []
    for line in entries:
        require(type(line) is tuple and len(line)==2 and natural(line[0])
                and (not ticks or ticks[-1] < line[0]), 'unordered writes')
        ticks.append(line[0])
        labels.append(line[1])
    require(names(labels), 'missing or repeated version')
    return ticks, labels


def _project(index, spans, selected, before):
    ticks, labels = index
    require(natural(before) and type(spans) is tuple and 0 < len(spans) <= 256
            and (selected is None or natural(selected) and selected < len(spans)),
            'invalid copy')
    left, right = [], []
    for span in spans:
        require(type(span) is tuple and len(span)==2 and all(map(natural,span))
                and ticks[0] <= span[0] <= span[1] < before, 'invalid snapshot interval')
        left.append(max(span[0], left[-1]) if left else span[0])
        right.append(span[1])
    for i in reversed(range(len(right)-1)):
        right[i] = min(right[i], right[i+1])
    # Each integer in [left[i],right[i]] admits a complete history. Pick
    # the earliest possible earlier reads and the latest possible later ones.
    reached = set()
    for i,(lo,hi) in enumerate(zip(left,right,strict=True)):
        require(lo <= hi, 'impossible read order')
        a, b = bisect_right(ticks,lo)-1, bisect_right(ticks,hi)
        reached.update(range(a,b))
        if i==selected:
            chosen = tuple(labels[a:b])
    reads = tuple(labels[i] for i in sorted(reached))
    return Projection(labels[bisect_right(ticks,before-1)-1], labels[-1], reads,
                      reads if selected is None else chosen)


def project(entries, spans, selected, before):
    """Pure reference interface. Distinguish the commit boundary from the prefix head."""
    return _project(_index(entries),spans,selected,before)


def _checked_commit(c, book, uses, tick):
    require(type(c) is Commit and type(c.use) is Use and natural(c.use.used)
            and natural(c.use.received) and names([c.attempt]) and names([c.message])
            and natural(c.sequence) and natural(c.committed) and natural(c.received)
            and c.use.used <= c.committed <= c.received < tick, 'invalid commitment')
    _check_job(c.use.job,book.resource)
    key = c.use.job.key
    require(uses.get(key)==c.use, 'wrong execution')
    return key


def _verify(book, uses, ledger, commits, audits, tick):
    require(type(ledger) is Ledger and ledger.complete is True
            and (ledger.batch,ledger.resource,ledger.revision)==
                (book.batch,book.resource,book.revision)
            and natural(ledger.received) and book.received <= ledger.received < tick
            and natural(ledger.through), 'invalid ledger')
    index = _index(ledger.entries)
    ticks = set(index[0])
    require(max(ticks) <= ledger.through, 'incomplete prefix')
    heads = {}
    for c in commits:
        key = _checked_commit(c,book,uses,tick)
        require(key not in heads and c.sequence not in ticks and c.sequence <= ledger.through
                and c.committed <= ledger.received,
                'conflicting commit')
        ticks.add(c.sequence)
        heads[key] = c
    out = {}
    for view in audits:
        require(type(view) is Audit and view.complete is True and natural(view.received)
                and view.received < tick, 'incomplete or late trace')
        c = view.commit
        key = _checked_commit(c,book,uses,tick)
        require(key not in out and heads.get(key)==c and c.committed <= view.received,
                'wrong delivery attempt')
        out[key] = _project(index, view.spans, view.selected, c.sequence)
    return out


def estimate(book, cutoff, sources, journal, ttl, tick, parsed, uses,
             ledger, commits, audits):
    """One cut. Missing/corrupt linkage returns None, never a negative verdict."""
    observer = PrefixObserver(book, (), cutoff, sources, journal, ttl, policy='direct')
    snapshot = observer.advance(tick, parsed, uses)
    error, origins = snapshot.stopped, {}
    if error is None:
        try:
            origins = _verify(book,observer.uses,ledger,commits,audits,tick)
        except (ValueError,TypeError,KeyError) as exc:
            error = str(exc) if isinstance(exc,ValueError) else 'invalid evidence'
    answers = []
    for job, row in zip(book.jobs,snapshot.answers,strict=True):
        base = tuple(row['phases'])
        valid = (error is None and job.key in observer.core._eligible and
                 job.key in observer.uses and len(base)==2 and base[0]=='q0')
        answers.append(dict(profile=PROFILE,key=job.key,tick_ns=tick,phases=base,
                            origin=origins.get(job.key) if valid else None,
                            error=error,automatic_defender_action_authorized=False))
    return tuple(answers)
