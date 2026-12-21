"""Passive per-task use-time checks, serialized with the actual operation owner."""
from copy import deepcopy
from threading import Lock

from .evaluate import binding, names, natural, require, roster_index
from .lab03_bridge import diagnose_task
from .task_receiver import decision_digest


class TaskRefresh:
    """One local trusted stream and its owner, on one clock, with non-reused event IDs.

    The service registers scoped evidence references at its lifecycle boundary.
    It does not supply a phase. This object cannot authorize an intervention.
    A digest identifies a decision within the trusted receiver log, not its author.
    """

    def __init__(self, enrollment, clock):
        self._roster = deepcopy(enrollment)
        self.key = binding(self._roster, task_bound=True)
        require(clock.domain == self.key[4], 'wrong local clock')
        self._origin, self._period, self._count, _ = roster_index(
            [self._roster], task_bound=True)[self.key]
        self._now = clock.now_ns
        self._lock = Lock()
        self._time = self._issued = self._arrived = -1
        self._last = self._origin
        self._latest = None
        self._closed = False
        self._start = None
        self._refs = frozenset()
        self._used = set()
        self._version = 0
        self._order = 0

    def _read_time(self):
        stamp = self._now()
        require(natural(stamp) and stamp >= self._time, 'backwards local clock')
        self._time = stamp
        self._order += 1
        return stamp

    def advance(self, evidence_ids):
        """Install the next operation within this task and retire the preceding one."""
        ids = list(evidence_ids)
        require(names(ids) and ids, 'missing or duplicated operation references')
        with self._lock:
            require(not self._closed and self._used.isdisjoint(ids), 'reopened or reused operation')
            start = self._read_time()
            self._refs = frozenset(ids)
            self._used.update(ids)
            self._start = start
            self._version += 1
            return start, self._order

    def finish(self):
        with self._lock:
            require(not self._closed, 'already finished')
            end = self._read_time()
            self._closed = True
            self._refs = frozenset()
            return end, self._order

    def accept(self, row, receipt):
        """Publish the complete received pair. A more recent ambiguous tick supersedes older data."""
        row, receipt = deepcopy((row, receipt))
        require(receipt.get('decision_sha256') == decision_digest(row), 'missing or mismatched decision digest')
        report = diagnose_task(row, enrollment=self._roster, receipt=receipt, now_ns=receipt['received_ns'])
        with self._lock:
            tick, issued, arrived = report['tick_ns'], report['issued_ns'], report['received_ns']
            require(tick > self._last and issued >= self._issued and self._arrived <= arrived,
                    'reordered decision')
            available = self._read_time()
            require(arrived <= available, 'future decision')
            self._last, self._issued, self._arrived = tick, issued, arrived
            cutoff = min(tick + self._period, self._roster.get('end_ns', tick + self._period))
            states = report['diagnostic_states']
            self._latest = dict(tick_ns=tick, received_ns=arrived, available_ns=available,
                                decision_sha256=receipt['decision_sha256'],
                                phase=states[0] if states else None,
                                deadline_ns=min(cutoff, report['valid_until_ns']) if states else None,
                                evidence_ids=report['evidence_ids'], blockers=report['blocking'])
            # Return a separate admission record for auditing, not a handle to internal state.
            return dict(tick_ns=tick, available_ns=available, order=self._order,
                        decision_sha256=receipt['decision_sha256'])

    def inspect(self):
        """Linearization point under the owner's lock. Always report a result and any uncertainty."""
        with self._lock:
            now = self._read_time()
            data = self._latest
            result = dict(checked_ns=now, order=self._order, latest_tick_ns=self._last if data else None,
                          decision_sha256=data['decision_sha256'] if data else None,
                          operation_version=self._version, stream_phase=None, owner_phase=None,
                          automatic_defender_action_authorized=False)
            if data is None:
                return dict(result, status='no_delivery')
            if data['phase'] is None:
                return dict(result, status='unsupported', blocking=list(data['blockers']))
            if now >= data['deadline_ns']:
                return dict(result, status='expired')
            result['stream_phase'] = data['phase']
            if self._closed:
                return dict(result, status='finished')
            if (self._start is None or self._start >= data['tick_ns']
                    or not self._refs.issuperset(data['evidence_ids'])):
                return dict(result, status='operation_changed')
            return dict(result, status='current', owner_phase=data['phase'])
