"""Passive receipt recheck for the shared command, delegation and intake profiles.

Use the same registration timestamps as the issuer. A second collection of
source records with new arrival times is NOT a copy of the original stream.
"""
from collections import deque
from copy import deepcopy

from .evaluate import binding_fields, natural, parse, require, roster_index
from .relation import PHASES
from .task_cohort import schedule
from .task_lineage import DISPATCH, RUNTIME
from .task_receiver import decision_digest
from .task_replay import distinct_sources
from .task_service import REQUEST
from .task_stream import MAX_INPUT_MESSAGES, MAX_LINE_BYTES, Registration


class Tee:
    """Single writer for two independent, bounded registration cursors."""

    def __init__(self, clock):
        self.issuer = Registration(clock)
        self.recipient = Registration(clock)

    def register(self, line=None, *, failure=None):
        left, right = self.issuer, self.recipient
        with left.lock, right.lock:
            if left.failure or right.failure:
                return False
            now = left.clock.now_ns()
            if failure or max(len(left.pending), len(right.pending)) >= MAX_INPUT_MESSAGES:
                left.failure = right.failure = (now, failure or 'registration_queue_overflow')
                return False
            require(isinstance(line, (bytes, str)), 'immutable registration line required')
            left.pending.append((now, line))
            right.pending.append((now, line))
            return True


def execution(observer):
    """Only for supported singletons. Freeze the invocation, not the phase name."""
    reg = observer.register.latest.registration
    service = observer.services.latest
    return (reg.token, reg.version, reg.context,
            *(service[k].frame.rows for k in (DISPATCH, RUNTIME, REQUEST)))


def _verdict(original, current, previous, present, checked, limit):
    if len(original['phases']) != 1:
        return 'original_uncertain'
    if checked - original['tick_ns'] > limit:
        return 'deadline_missed'
    if not natural(original['valid_until_ns']) or checked >= original['valid_until_ns']:
        return 'original_expired'
    if current['phases'] != original['phases']:
        return 'support_changed'
    if previous is None or previous != present:
        return 'execution_changed'
    if not natural(current['valid_until_ns']) or checked >= current['valid_until_ns']:
        return 'support_expired'
    return 'retained'


def receive(pipe, roster, guard, registration, receiver, deadline_ns):
    """Consume ordered newline-delimited live rows. EOF leaves explicit missing slots.

    The caller owns a trusted bounded pipe and an exact tee of the common
    registration clock. Invalid wire data invalidates the run. There is no
    credential, action or ground truth on this boundary.
    """
    grids = roster_index(roster, task_bound=True)
    clock = registration.clock
    require(guard.last == -1 and not guard.seen and set(guard.observers) == set(grids)
            and all(k[4] == clock.domain for k in grids), 'fresh matching cohort required')
    require(isinstance(receiver, str) and distinct_sources((*guard.enrolled, receiver)),
            'separate receiver required')
    require(natural(deadline_ns) and deadline_ns > 0, 'invalid deadline')
    mirror = deepcopy(guard)
    pending = deque()
    prior_issue = prior_check = -1
    cache = {}
    eof = False
    for tick, due in schedule(grids):
        expected = None
        for key in due:
            if not eof:
                line = pipe.readline(MAX_LINE_BYTES + 1)
                eof = not line
            result = dict(binding_fields(key), receiver=receiver, tick_ns=tick,
                          deadline_ns=deadline_ns, phases=list(PHASES), valid_until_ns=None,
                          automatic_defender_action_authorized=False)
            if eof:
                yield dict(result, reason='missing_delivery', issued_ns=None,
                           received_ns=None, checked_ns=None, decision_sha256=None)
                continue
            arrived = clock.now_ns()
            require(len(line) <= MAX_LINE_BYTES and line.endswith(b'\n'), 'invalid decision frame')
            row = parse(line)
            issued = row.get('issued_ns') if isinstance(row, dict) else None
            require(natural(issued) and natural(arrived) and max(tick, prior_issue) <= issued <= arrived
                    and prior_check <= arrived, 'invalid handoff chronology')
            batch, error = registration.before(arrived)
            require(len(pending) + len(batch) <= MAX_INPUT_MESSAGES, 'issuer replay backlog exceeded')
            pending.extend(batch)
            if expected is None:
                # A slow receiver can be several issuer ticks behind. Keep
                # later records pending for the original schedule.
                prefix = []
                while pending and pending[0][0] < tick:
                    prefix.append(pending.popleft())
                _, issue_error = registration.before(tick)
                expected = iter(guard.cut(tick, due, guard.events(prefix), issue_error))
            original = next(expected)
            pin = decision_digest(row)
            require(pin == decision_digest(dict(original, issued_ns=issued)),
                    'wrong order or decision does not reproduce from issuer prefix')
            if arrived != mirror.last:
                cache = {key: mirror.cut(arrived, [key], mirror.events(batch), error)[0]}
            else:
                require(not batch, 'registration changed behind the receiver clock')
                if key not in cache:
                    cache[key] = mirror._row(key, arrived)
            current = cache[key]
            before = execution(guard.observers[key]) if len(original['phases']) == 1 else None
            after = execution(mirror.observers[key]) if len(current['phases']) == 1 else None
            result.update(issued_ns=issued, received_ns=arrived, decision_sha256=pin,
                          issued_phases=original['phases'], receipt_phases=current['phases'],
                          receipt_reason=current['reason'], receipt_evidence=current['evidence_ids'])
            # Do not silently retain a receipt-time answer if new evidence
            # was registered while checking it. Never consume a later prefix
            # or assign information from it to the original receipt.
            with registration.lock:
                checked = clock.now_ns()
                require(natural(checked) and checked >= arrived, 'invalid check clock')
                changed = bool((registration.pending and registration.pending[0][0] < checked)
                               or (registration.failure and arrived <= registration.failure[0] < checked))
            # The consumer finishes its check on this task's clock. A later
            # task tick supersedes this row even when the next reply is lost.
            _, period, _, end = grids[key]
            horizon = min(tick + period, end)
            reason = _verdict(original, current, before, after, checked, deadline_ns)
            if checked >= horizon and reason == 'retained':
                reason = 'superseded'
            if changed and reason == 'retained':
                reason = 'newer_input_pending'
            result['input_changed_during_check'] = changed
            if reason == 'retained':
                result.update(phases=original['phases'],
                              valid_until_ns=min(horizon, original['valid_until_ns'], current['valid_until_ns']))
            prior_issue, prior_check = issued, checked
            yield dict(result, reason=reason, checked_ns=checked)
    require(eof or not pipe.readline(1), 'extra delivery')
