"""Observed queue comparability for held-out cohorts, separate from accuracy."""
from bisect import bisect_right
from collections import Counter, defaultdict

from .evaluate import binding, require
from .relation import ACTIVE, PHASE_REQUIREMENTS
from .task_changes import continuous_labels
from .secondary_controls import use_signature
from .task_assignment import OPERATION
from .task_replay import COMPLETION, QUEUE, PairedWorkSnapshots, QueueCensus, read_observation


WORK_PHASES = {p: code for p, (_, code) in PHASE_REQUIREMENTS.items() if code}


class QueueControls:
    """Audit the original inputs at scheduled ticks without reading predicted phases.

    The work unit is a single item in a complete task-bound census. An
    observation supports activity at its own timestamp, up to the registered
    freshness bound. It cannot certify uninterrupted execution until receipt.
    """

    def __init__(self, *, session_wide=False):
        self.session_wide = session_wide
        self.samples = defaultdict(list)
        self.uses = {}
        self.owners = defaultdict(set)
        self.completed = {}
        self.registrations = defaultdict(set)
        self.invalid_registration = False

    def track(self, key, sources, event, arrived):
        """Check identifiers across the entire sealed journal, also between ticks."""
        try:
            fact = read_observation(key, sources, True, event['evidence_id'], event['source_id'],
                                    event['body'], arrived, measured_work=True)
        except ValueError:
            # The normal stream records malformed inputs without interpreting them.
            if OPERATION in sources.get(event['source_id'],{}).get('kinds',()):
                self.invalid_registration = True
            return
        if fact.kind == COMPLETION:
            self.completed[key] = min(self.completed.get(key, fact.start_ns), fact.start_ns)
        tokens = [item[0] for item in fact.census.items] if fact.census else []
        if fact.work_token:
            tokens.append(fact.work_token)
        if fact.registration:
            tokens.append(fact.registration.token)
            self.registrations[key].add((fact.start_ns, fact.registration.version,
                                         fact.registration.token, fact.registration.context))
        for token in tokens:
            self.owners[self.operation(key, token)].add(key)

    def operation(self, key, token):
        entity, sid, epoch, _, clock, _ = key
        # /4 treats every clock in a session as one operation namespace.
        # The owner remains the full task key, including its own clock.
        if self.session_wide:
            return entity, sid, epoch, token
        return entity, sid, epoch, clock, token

    def observe(self, observer, row):
        key, tick = observer.key, row['tick_ns']
        queue = observer.queue
        if isinstance(queue, PairedWorkSnapshots):
            queue = queue.views[QUEUE]
        census = queue.census
        if not isinstance(census, QueueCensus):
            return
        if (row['queue_status'] != 'complete_census' or 'input_error' in row or observer.completion
                or not census.complete or len(census.items) != 1 or not queue.asof < tick < queue.end):
            return
        token, code, admitted, remaining = census.items[0]
        if admitted is None or row['work_at_snapshot'][code] != ACTIVE:
            return
        if observer.register is not None:
            claim = row['operation_binding']
            if claim['status'] != 'verified' or claim['operation_id'] != token:
                return
        elif any(w.work_token and w.work_token != token for w in observer.active):
            return
        self.samples[key].append((tick, row['snapshot_ns'], self.operation(key, token), (code, admitted, remaining)))
        if code=='B' and getattr(observer,'services',None) is not None:
            self.uses[key,tick] = use_signature(observer,token,row['snapshot_ns'],remaining)

    def compare(self, intervals, membership, groups, endpoints):
        """One-to-one tick matching by exact code, admission depth and residual work.

        Separately adjudicated intervals enter only after replay. Exclude any
        operation token seen on parallel tasks of the same session, even if a
        later snapshot exposed the collision. No prediction is changed.
        """
        labels = defaultdict(list)
        for row in intervals:
            labels[binding(row, task_bound=True)].append(
                (row['start_ns'], row['end_ns'], row['context'], row['phase'], False))
        demands, controls = Counter(), Counter()
        operations = defaultdict(set)
        for key, samples in self.samples.items():
            epochs = continuous_labels(sorted(labels[key]))
            starts = [item[0] for item in epochs]
            role = groups[membership[key]]
            for tick, snapshot, operation, signature in samples:
                i = bisect_right(starts, tick) - 1
                if i < 0 or len(self.owners[operation]) != 1:
                    continue
                start, end, context, phase, _ = epochs[i]
                if not start <= snapshot < tick < end:
                    continue
                if role == 'ordinary_control' and context == 'benign' and phase == 'q0':
                    controls[signature] += 1
                elif (role == 'autonomous_incident' and context == 'incident'
                      and WORK_PHASES.get(phase) == signature[0]):
                    demands[signature] += 1
                else:
                    continue
                operations[phase, signature[0]].add(operation)
        result = {}
        # A and B have disjoint support, so no control tick can be used twice.
        require(len(set(WORK_PHASES.values())) == len(WORK_PHASES), 'nonunique phase work codes')
        for phase, code in WORK_PHASES.items():
            n = endpoints[phase]['known_phase_ticks']
            observed = sum(count for sig, count in demands.items() if sig[0] == code)
            available = sum(count for sig, count in controls.items() if sig[0] == code)
            matched = sum(min(count, controls[sig]) for sig, count in demands.items() if sig[0] == code)
            require(matched <= observed <= n, 'inconsistent observed work denominator')
            result[phase] = dict(code=code, known_phase_ticks=n, matched_ticks=matched, unmatched_ticks=n-matched,
                                 unverified_work_ticks=n-observed, missing_control_ticks=observed-matched,
                                 eligible_control_ticks=available, incident_operations=len(operations[phase, code]),
                                 control_operations=len(operations['q0', code]))
        return result
