"""Shadow-only linkage of the job offered to a worker and its actual dequeue.

An independent job broker holds immutable offers (possibly more than one).
The worker records the consumed slot, NOT a phase, incident or order id.
Both trusted snapshots close at the operation boundary on the same clock.
No receiver is allowed to use these shadow results to actuate a policy.
"""
from dataclasses import dataclass

from .evaluate import names, natural, require
from .task_lineage import DISPATCH, RUNTIME, ORDERS, ANCHORS
from .task_revision_check import Review, attested


@dataclass(frozen=True)
class Offer:
    slot: str
    revision: str
    root: str
    job: str
    author: str
    sent: int
    reviews: tuple = ()


@dataclass(frozen=True)
class Pickup:
    slot: str
    revision: str
    process: str
    actor: str
    acquired: int


@dataclass(frozen=True)
class Snapshot:
    key: tuple
    token: str
    version: int
    asof: int
    complete: bool
    rows: tuple


@dataclass(frozen=True)
class PickupPolicy:
    issuer: str
    worker: str
    actor: str
    max_age_ns: int
    require_review: bool = False


class PickupHistory:
    """Immutable starts. A conflicting snapshot cannot be undone by expiry."""
    def __init__(self, key, policy, sources):
        from .task_replay import distinct_sources
        require(type(policy) is PickupPolicy and type(policy.require_review) is bool
                and names([policy.issuer, policy.worker]) and names([policy.actor])
                and natural(policy.max_age_ns) and policy.max_age_ns > 0
                and distinct_sources([*sources, policy.issuer, policy.worker]),
                'expected separate broker and worker')
        self.key = key
        self.policy = policy
        self.pending = []
        self.by_version = {}

    def add(self, source, ref, snap, arrival):
        broker = source == self.policy.issuer
        require((broker or source == self.policy.worker) and names([ref])
                and type(snap) is Snapshot and snap.key == self.key and type(snap.key) is tuple
                and names([snap.token]) and natural(snap.version) and snap.version > 0
                and type(snap.complete) is bool and type(snap.rows) is tuple
                and all(map(natural, (snap.asof, arrival))) and snap.asof <= arrival,
                'invalid assignment snapshot')
        for x in snap.rows:
            if broker:
                require(type(x) is Offer and all(names([s]) for s in
                        (x.slot, x.revision, x.root, x.job, x.author))
                        and natural(x.sent) and x.sent < snap.asof
                        and type(x.reviews) is tuple and all(type(r) is Review
                            and names([r.reviewer]) and names([r.revision]) and names([r.state])
                            and natural(r.submitted) and r.submitted <= snap.asof
                            and type(r.eligible) is bool for r in x.reviews), 'invalid offer')
            else:
                require(type(x) is Pickup and all(names([s]) for s in
                        (x.slot, x.revision, x.process, x.actor))
                        and natural(x.acquired) and x.acquired <= snap.asof, 'invalid pickup')
        self.pending.append((arrival, broker, ref, snap))

    def advance(self, tick):
        count = 0
        for arrival, broker, ref, snap in self.pending:
            if arrival >= tick:
                break
            self.by_version.setdefault(snap.version, []).append((broker, ref, snap))
            count += 1
        del self.pending[:count]

    def match(self, row, state, registration):
        """Join a single committed physical choice, never merely a permitted one."""
        start = registration.start_ns
        op = registration.registration
        tick = row['tick_ns']
        records = self.by_version.get(op.version, ())
        row['pickup_evidence_ids'] = sorted(ref for _, ref, _ in records)
        row['evidence_ids'] = sorted(set(row['evidence_ids']) | set(row['pickup_evidence_ids']))
        end = start + self.policy.max_age_ns
        if (len(records) != 2 or {b for b, _, _ in records} != {False, True} or tick >= end
                or not all(s.token == op.token and s.asof == start and s.complete
                           for _, _, s in records)):
            return None
        by_role = {b: s for b, _, s in records}
        worker, broker = by_role[False], by_role[True]
        if (len(worker.rows) != 1 or not names([x.slot for x in broker.rows])
                or not names([x.root for x in broker.rows])
                or not names([x.job for x in broker.rows])):
            return None
        p, = worker.rows
        options = [x for x in broker.rows if (x.slot, x.revision) == (p.slot, p.revision)]
        if len(options) != 1:
            return None
        x, = options
        if p.actor != self.policy.actor or not x.sent < p.acquired < start:
            return None
        frames = state.latest
        # The dispatch roster may contain several alternatives. A different
        # *sole* origin, process, or local job is a contradiction, never a vote.
        launches = dict(frames[DISPATCH].frame.rows)
        runs = dict(frames[RUNTIME].frame.rows)
        # The complete offer set must agree with the dispatch ledger.
        expected = {o.root: (o.job, o.sent, True) for o in broker.rows}
        # In this shadow contract isolated, pre-start workers can be standing
        # by for different jobs. The pickup channel attests which one consumed
        # this token. Never reinterpret an ambiguous legacy archive implicitly.
        if (launches != expected or x.root not in runs or not runs.keys() <= launches.keys()
                or not names([v[0] for v in runs.values()])
                or not all(iso and launches[k][1] < t < start for k, (_, t, iso) in runs.items())):
            return None
        process, started, isolated = runs[x.root]
        if not (isolated and p.process == process and p.acquired < started < start):
            return None
        history = state.root_claims.get(x.root, {})
        orders = dict(frames[ORDERS].frame.rows)
        anchors = dict(frames[ANCHORS].frame.rows)
        if len(history) != 1 or x.root in orders and x.root in anchors:
            return None
        if x.root in orders and orders[x.root][1] < x.sent:
            if self.policy.require_review:
                # A decision must precede consumption and remain unopposed
                # until start. A late reapproval cannot erase a withdrawn one.
                if (not attested(x.revision, x.author, p.actor, p.acquired, x.reviews)
                        or any(r.eligible and r.submitted >= p.acquired
                               and r.revision == x.revision and r.state != 'COMMENTED'
                               for r in x.reviews)):
                    return None
            status = 'ordered'
        elif x.root in anchors and anchors[x.root][1] > started:
            status = 'linked'
        else:
            return None
        return status, end
