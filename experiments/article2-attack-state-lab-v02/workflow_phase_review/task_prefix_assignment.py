"""Passive prefix estimates for pre-enrolled, single-use task reservations.

The input transport must authenticate each stream and deliver a complete
registration prefix through the cut. In particular a channel name is not
proof that two authorities are independent. One writer, ordered snapshots,
one Journal per authority across batches. In-memory, no enforcement.
"""
from dataclasses import dataclass, replace

from .evaluate import binding, natural, require
from .relation import PHASES
from .task_cohort import Cohort, decision
from .task_injections import project
from .task_replay import distinct_sources
from .task_shared_assignment import (AssignmentCohort, SINGLE, Use, _catalogue,
                                     _check_job, _same, constraints)


PROFILE = 'Lab02-prefix-assignment-shadow/1'


@dataclass(frozen=True)
class Spend:
    """Independent consumption of a capacity-one slot at the resource owner."""
    use: Use
    slot: str
    received: int


@dataclass(frozen=True)
class Snapshot:
    batch: str
    serial: int
    tick: int
    answers: tuple
    retracted: tuple
    stopped: str | None


def prefix_roles(book, worlds, confirmed, spends, policy):
    """Project *before* matching. The missing jobs might never execute."""
    ids = tuple(i for i,job in enumerate(book.jobs) if job.key in confirmed)
    if not ids:
        return {}
    options = tuple(tuple(w[i] for i in ids) for w in worlds)
    if policy != 'channels':
        require(policy in ('owner', 'either', 'direct'), 'unknown authority model')
        universe = frozenset(s.name for s in book.slots)
        owner = tuple(frozenset((spends[k].slot,)) if k in spends else universe
                      for i in ids for k in (book.jobs[i].key,))
        # 'either': the owner is correct, or the ordinary channel budget holds.
        # 'owner': all three channels may share an arbitrary common failure.
        options = (owner,) if policy != 'either' else (*options, owner)
    projected = project(options)
    if projected is None:
        return None
    ordinary = {slot.name for slot in book.slots if slot.ticket}
    result = {}
    for i, slots in zip(ids, projected, strict=True):
        k = book.jobs[i].key
        if policy == 'direct' and k not in spends:
            continue
        if slots <= ordinary or slots.isdisjoint(ordinary):
            result[k] = 'ticket' if slots <= ordinary else 'case'
    return result


class PrefixObserver:
    """One immutable enrolment. A later contradiction ends this generation."""

    def __init__(self, book, channels, cutoff, sources, journal, ttl, *,
                 domains=SINGLE, policy='channels'):
        _catalogue(book)
        require(policy in ('channels','owner','either','direct') and
                distinct_sources([*sources, 'slot-owner']), 'invalid owner model')
        self.jobs = {j.key:j for j in book.jobs}
        self.core = AssignmentCohort(tuple(self.jobs),sources,journal,ttl,domains=domains)
        self.book, self.cutoff, self.policy = book, cutoff, policy
        self.serial, self.start, self.end = 0, cutoff, book.received+ttl
        self.uses, self.spends, self.active = {}, {}, {}
        self.stopped = None
        self.slots = {s.name for s in book.slots}
        require(journal.claim(book), 'replayed reservation')
        self.worlds = constraints(book,channels,cutoff,ttl,domains)

    def _accept(self, tick, uses, spends):
        known = {x.slot for x in self.spends.values()}
        for view in uses:
            require(type(view) is Use and _same(self.book,view)
                    and natural(view.received) and natural(view.used)
                    and self.start <= view.received < tick
                    and self.cutoff <= view.used <= view.received, 'invalid execution receipt')
            _check_job(view.job,self.book.resource)
            key = view.job.key
            require(key not in self.uses and self.jobs[key]==view.job, 'reused or replaced job')
            self.uses[key] = view
        for line in spends:
            require(self.policy!='channels' and type(line) is Spend and type(line.use) is Use
                    and natural(line.received) and self.start <= line.received < tick
                    and natural(line.use.received) and natural(line.use.used)
                    and self.cutoff <= line.use.used <= line.use.received <= line.received
                    and _same(self.book,line.use) and type(line.slot) is str
                    and line.slot in self.slots and line.slot not in known, 'invalid owner record')
            _check_job(line.use.job,self.book.resource)
            key = line.use.job.key
            require(key not in self.spends and self.jobs[key]==line.use.job, 'wrong consumption')
            self.spends[key] = line
            known.add(line.slot)
        for key in self.spends.keys() & self.uses.keys():
            actual, owner = self.uses[key], self.spends[key].use
            require(actual==replace(owner,received=actual.received),'contradictory consumption')

    def _answers(self, tick, parsed, uses, spends):
        # Before the final row check all shared evidence, even records from
        # operations with no consumption witness on this cut.
        self.core._eligible.clear()
        due = tuple(self.jobs)
        rows = Cohort.cut(self.core,tick,due,parsed)
        require(not self.core.failure, 'registration conflict')
        self._accept(tick,uses,spends)
        observed, ends, refs = {}, [self.end], set()
        for key,row in zip(due,rows,strict=True):
            require(binding(row,task_bound=True)==key and not row['conflicts'], 'conflicting claim')
            if key not in self.uses or key not in self.core._eligible:
                require(key not in self.active,'expired or withdrawn observation')
                continue
            token, ver, start, at, expires = self.core._eligible[key]
            use = self.uses[key]
            require((token,ver)==(use.job.token,use.job.version) and
                    self.cutoff<=start<=use.used<=at<tick<expires and
                    len(row['phases'])==2 and row['phases'][0]=='q0', 'unconfirmed execution')
            observed[key] = row
            refs.update(row['evidence_ids'])
            ends.append(expires)
        # A consumption is binding even if a service record has not arrived.
        # It constrains assignments, never by itself establishes a mechanism.
        by_key = prefix_roles(self.book,self.worlds,self.uses,self.spends,self.policy)
        require(by_key is not None, 'infeasible prefix')
        output, current = [], {}
        for key,row in zip(due,rows,strict=True):
            if key not in observed or key not in by_key:
                # Any standalone base singleton is outside this diagnostic's
                # contract. It cannot count as a validated prefix estimate.
                if len(row['phases'])==1:
                    row = decision(key,tick,'unsupported_context')
                row.update(assignment_applied=False)
            else:
                role = by_key[key]
                phase = row['phases'][int(role=='case')]
                limit = min(ends)
                if key in self.active:
                    old, expiry = self.active[key]
                    require(old==phase and tick<expiry, 'replaced phase or expired evidence')
                    limit = min(limit,expiry)
                current[key] = phase,limit
                row.update(assignment_applied=True,assignment=role,phases=[phase],
                           reason='confirmed_prefix',valid_until_ns=limit,
                           evidence_ids=sorted(refs))
            row.update(observer_profile=PROFILE,assignment_policy=self.policy,
                       automatic_defender_action_authorized=False)
            output.append(row)
        require(self.active.keys() <= current.keys(),'lost support')
        self.active = current
        return tuple(output)

    def advance(self, tick, parsed=(), uses=(), spends=(), *, revoked=False):
        """Emit a replacement of the prior snapshot, including explicit withdrawals.

        Keys without enough evidence remain in the denominator. The caller
        supplies all new receipts in [previous_tick,tick) once, from one clock.
        """
        require(natural(tick) and self.start < tick, 'nonincreasing cut')
        self.serial += 1
        withdrawn = ()
        if self.stopped is None:
            try:
                require(revoked is False, 'revoked')
                require(tick < self.end, 'expired batch')
                answers = self._answers(tick,parsed,uses,spends)
            except (ValueError,TypeError,KeyError,RecursionError) as error:
                self.stopped = str(error) if isinstance(error,ValueError) else 'invalid evidence'
        if self.stopped is not None:
            withdrawn = tuple(self.active)
            self.active = {}
            answers = tuple(dict(decision(k,tick,'prefix_unconfirmed'),observer_profile=PROFILE,
                                 assignment_applied=False) for k in self.jobs)
        self.start = tick
        return Snapshot(self.book.batch,self.serial,tick,answers,withdrawn,self.stopped)


class Receiver:
    """Trusted, ordered stream for one batch. Never act on stale replies."""

    def __init__(self, book):
        self.batch = book.batch
        self.keys = tuple(j.key for j in book.jobs)
        self.epoch, self.tick = 0, -1
        self.received = -1
        self.closed = False
        self.live = {}

    def install(self, snapshot, received):
        require(natural(received) and received>=self.received, 'bad delivery clock')
        self.received = received
        if self.closed or snapshot.batch!=self.batch or snapshot.serial<=self.epoch:
            return False
        live = {}
        try:
            require(snapshot.stopped is None and not snapshot.retracted
                    and natural(snapshot.tick) and self.tick<snapshot.tick<=received
                    and tuple(binding(r,task_bound=True) for r in snapshot.answers)==self.keys,
                    'invalid snapshot')
            for k,r in zip(self.keys,snapshot.answers,strict=True):
                require(r['tick_ns']==snapshot.tick and r['observer_profile']==PROFILE
                        and r['automatic_defender_action_authorized'] is False,'non-diagnostic')
                if r['assignment_applied']:
                    require(len(r['phases'])==1 and r['phases'][0] in PHASES
                            and natural(r['valid_until_ns']), 'invalid estimate')
                    if received<r['valid_until_ns']:
                        live[k] = r['phases'][0],r['valid_until_ns']
        except (ValueError,TypeError,KeyError):
            self.live, self.closed = {}, True
            return False
        self.epoch, self.tick, self.live = snapshot.serial, snapshot.tick, live
        return True

    def phase(self, key, at):
        require(natural(at) and at>=self.received,'invalid query time')
        self.received = at
        p,end = self.live.get(key,(None,0))
        return p if at<end else None
