"""Apply a harmless marker at the owner of one task and its authoritative lifetime.

One instance represents one non-reused enrollment. The service calls finish() at
its actual lifecycle boundary. Both finish() and committing a marker serialize
on the same lock. The clock must use the domain in the enrolled binding.
"""
import threading
import time

from workflow_phase_review.evaluate import PHASES, binding as task_binding, names, natural, require
from workflow_phase_review.task_stream import WORK_VERSION


class ConditionalUse:
    """Consume native live decisions delivered through the trusted local task lane."""

    def __init__(self, binding, task_id, *, origin_ns, period_ns, tick_count, now_ns=time.monotonic_ns,
                 eligible_phases=('q3', 'q5')):
        self.key = task_binding({'binding': binding, 'task_id': task_id}, task_bound=True)
        require(natural(origin_ns) and natural(period_ns) and period_ns > 0
                and natural(tick_count) and tick_count > 0, 'invalid registered decision grid')
        allowed = tuple(eligible_phases)
        require(allowed and len(set(allowed)) == len(allowed) and all(phase in PHASES for phase in allowed),
                'invalid eligible phases')
        self._eligible = frozenset(allowed)
        self._origin = origin_ns
        self._period = period_ns
        self._last_grid_tick = origin_ns + period_ns * tick_count
        self._lock = threading.Lock()
        self._now = now_ns
        self._began = now_ns()
        require(natural(self._began), 'invalid service clock at admission')
        self._last_now = self._began
        self._ended = None
        self._sealed_tick = origin_ns
        self._markers = []

    def _time(self):
        value = self._now()
        require(natural(value) and value >= self._last_now, 'service clock moved backwards')
        self._last_now = value
        return value

    def finish(self, *, close=None):
        """Seal use and synchronously run the resource's close operation under the same lock.

        The returned time marks the reservation for closure. A close failure propagates
        to the first caller and leaves use sealed. A retry returns the original time.
        The close operation must not re-enter this owner.
        """
        with self._lock:
            if self._ended is None:
                self._ended = self._time()
                if close is not None:
                    close()
            return self._ended

    @property
    def markers(self):
        with self._lock:
            return tuple(marker.copy() for marker in self._markers)

    def apply(self, decision):
        """Commit at most one marker per enrolled tick while the task is still active."""
        key, phase, tick, issued, expiry = None, None, None, None, None
        if isinstance(decision, dict):
            tick = decision.get('tick_ns')
            issued = decision.get('issued_ns')
            expiry = decision.get('valid_until_ns')
            if decision.get('type') == 'decision' and decision.get('observer_profile') == WORK_VERSION:
                try:
                    key = task_binding(decision, task_bound=True)
                except ValueError:
                    pass
                phases = decision.get('phases')
                if (not decision.get('input_error') and decision.get('task_applicability') == 'unverified'
                        and isinstance(phases, list) and len(phases) == 1 and names(phases)
                        and phases[0] in self._eligible):
                    expected = ('independently_authorized_exclusive_task' if phases[0] == 'q0'
                                else 'closed_task_mechanisms')
                    if decision.get('reason') == expected:
                        phase = phases[0]
        with self._lock:
            now = self._time()
            receipt = {'status': 'invalid_decision', 'applied': False, 'use_ns': now, 'tick_ns': tick,
                       'phase': None}
            if key is None:
                return receipt
            if key != self.key:
                return dict(receipt, status='foreign_task')
            if self._ended is not None:
                return dict(receipt, status='task_finished')
            if (not natural(tick) or not self._origin < tick <= self._last_grid_tick
                    or (tick - self._origin) % self._period):
                return dict(receipt, status='off_grid')
            if not natural(issued) or not self._began <= tick <= issued <= now:
                return dict(receipt, status='invalid_issue_time')
            if tick <= self._sealed_tick:
                return dict(receipt, status='duplicate_or_superseded')
            if now >= tick + self._period:
                return dict(receipt, status='expired')
            self._sealed_tick = tick
            if phase is None:
                return dict(receipt, status='ineligible_estimate')
            if not natural(expiry) or expiry <= tick:
                return dict(receipt, status='unverified_evidence_lifetime')
            if now >= expiry:
                return dict(receipt, status='expired_evidence')
            marker = dict(receipt, status='applied', applied=True, phase=phase)
            self._markers.append(marker.copy())
            return marker
