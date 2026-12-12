"""Passive receipt/use-time checks for guarded operation estimates on one enrolled task.

The caller supplies authenticated, consecutively numbered lifecycle receipts at their
actual local delivery time. A heartbeat attests continuity through its source time.
The output describes support at that cutoff; transport delay leaves an uncertainty
interval until use. There is deliberately no actuator or access to evaluation truth.
"""
import gzip
from hashlib import sha256
import json
from pathlib import Path

from workflow_phase_review.relation import PHASES, binding_key, natural
from .estimator import LOCAL_PROFILE, VERSION

CONSUMER_PROFILE = 'lab02.guard-consumer.analogue-q3-q5/1'
SUPPORTED_POINTS = {('q3', 'A'), ('q5', 'B')}


class ConsumerGuard:
    """Revalidate an upstream q3/q5 analogue estimate for one local exercise."""

    def __init__(self, binding, task_token, *, period_ns, max_age_ns, evidence_profile=None):
        self.binding = binding_key(binding)
        if not isinstance(task_token, str) or not task_token.strip():
            raise ValueError('missing enrolled task')
        if not natural(period_ns) or not natural(max_age_ns) or min(period_ns, max_age_ns) <= 0:
            raise ValueError('positive duration required')
        self.task = task_token
        self.profile_verified = evidence_profile == CONSUMER_PROFILE
        self.period = period_ns
        self.max_age = max_age_ns
        self.now = -1
        self.sequence = 0
        self.lifecycle_asof = -1
        self.interval = None
        self.completed = False
        self.gap = False
        self.last_tick = -1
        self.last_issued = -1
        self.last_snapshot = -1
        self.prediction = None

    def _time(self, now):
        if not natural(now) or now < self.now:
            raise ValueError('consumer clock not monotone')
        self.now = now

    def _matches(self, binding, task):
        return isinstance(binding, (tuple, list)) and tuple(binding) == self.binding and task == self.task

    def lifecycle(self, *, kind, binding, task_token, seq, source_ns, received_ns, interval=None):
        """Receiver delivery callback. Scope includes clock domain and source epoch.

        An 'open' supplies the independently bound validity interval. 'progress'
        is an authenticated sequential feed marker; 'finish' is terminal. A feed
        gap requires a fresh verified enrollment. Foreign traffic consumes no
        sequence numbers in this per-task lane.
        """
        self._time(received_ns)
        if not self._matches(binding, task_token):
            return 'foreign_lifecycle'
        if self.completed:
            return 'task_completed'
        if self.gap:
            return 'lifecycle_gap'
        if not natural(seq) or seq != self.sequence + 1 or not natural(source_ns) or not (
                self.lifecycle_asof <= source_ns <= received_ns):
            self.gap = True
            return 'lifecycle_gap'
        if kind == 'open':
            if self.sequence or not isinstance(interval, (tuple, list)) or len(interval) != 2 or not all(
                    natural(v) for v in interval) or interval[1] <= interval[0]:
                self.gap = True
                return 'invalid_open'
            self.interval = tuple(interval)
        elif kind not in ('progress', 'finish') or self.interval is None or interval is not None:
            self.gap = True
            return 'invalid_lifecycle'
        self.sequence = seq
        self.lifecycle_asof = source_ns
        self.completed = kind == 'finish'
        return 'task_completed' if self.completed else 'recorded'

    def lost_lifecycle(self, *, received_ns):
        """Record a locally detected loss/disconnection in the enrolled lifecycle feed."""
        self._time(received_ns)
        self.gap = True

    def receive(self, row, *, task_token, issued_ns, received_ns):
        """Deliver an authenticated estimate. A newer ambiguous row revokes an earlier point."""
        self._time(received_ns)
        if not self.profile_verified:
            return self._result('unsupported_consumer_profile')
        if not isinstance(row, dict) or not self._matches(row.get('binding'), task_token):
            return self._result('foreign_prediction')
        tick = row.get('tick_ns')
        if not natural(tick) or not natural(issued_ns) or not tick <= issued_ns <= received_ns:
            self.prediction = None
            return self._result('invalid_prediction_time')
        if tick <= self.last_tick:
            # A retransmission must never restore a previously superseded point.
            if tick == self.last_tick:
                self.prediction = None
            return self._result('nonincreasing_prediction_tick')
        self.last_tick = tick
        self.prediction = None
        if issued_ns < self.last_issued:
            return self._result('nonmonotone_issue')
        self.last_issued = issued_ns
        if row.get('version') != VERSION or row.get('evidence_profile') != LOCAL_PROFILE:
            return self._result('unsupported_prediction')
        if row.get('reason') == 'task_completed':
            if row.get('work_at_snapshot') != 'completed' or row.get('phases') != list(PHASES):
                return self._result('inconsistent_completion')
            self.completed = True
            return self._result('task_completed')
        phases = row.get('phases')
        state = row.get('work_at_snapshot')
        source = row.get('snapshot_ns')
        # Forward the producer's own singleton only when the complete local contract agrees.
        if (not isinstance(phases, list) or len(phases) != 1 or not isinstance(phases[0], str)
                or not isinstance(state, str) or (phases[0], state) not in SUPPORTED_POINTS
                or row.get('context_only_phases') != ['q3', 'q5']
                or row.get('reason') != 'verified_task_operation'):
            return self._result('no_supported_point')
        if (not natural(source) or not self.last_snapshot <= source <= tick or
                not natural(row.get('work_age_ns')) or row['work_age_ns'] != tick - source):
            return self._result('invalid_snapshot_time')
        self.last_snapshot = source
        self.prediction = (tick, source, phases[0])
        return self.use(received_ns)

    def _result(self, reason, phase=None):
        return {
            'consumer_profile': CONSUMER_PROFILE if self.profile_verified else None,
            'binding': list(self.binding), 'task_token': self.task, 'checked_ns': self.now,
            'phases': [phase] if phase else list(PHASES), 'reason': reason,
            'snapshot_ns': self.prediction[1] if self.prediction else None,
            'lifecycle_asof_ns': self.lifecycle_asof if self.lifecycle_asof >= 0 else None,
        }

    def use(self, now_ns):
        self._time(now_ns)
        if not self.profile_verified:
            return self._result('unsupported_consumer_profile')
        if self.completed:
            return self._result('task_completed')
        if self.gap or self.interval is None:
            return self._result('lifecycle_unavailable')
        if self.prediction is None:
            return self._result('no_supported_point')
        tick, source, phase = self.prediction
        if not self.interval[0] <= source <= tick <= now_ns < self.interval[1]:
            return self._result('outside_task_validity')
        if now_ns - source > self.max_age or now_ns - tick > self.period:
            return self._result('stale_at_use')
        if now_ns - self.lifecycle_asof > self.max_age:
            return self._result('stale_lifecycle')
        return self._result('supported_at_observed_cutoff', phase)


def audit_archived_receipts(folder):
    """Use client truth only to identify five archived errors for retrospective auditing."""
    root=Path(folder)
    plan=json.loads((root/'protocol.json').read_bytes())
    report=json.loads((root/'result.json').read_bytes())
    late=[]
    all_known=0
    for i in range(plan['n']):
        pred,truth=(root/'measured'/f'pred-{i:02}.json.gz',root/'measured'/f'ref-{i:02}.json')
        raw=pred.read_bytes()
        truth_raw=truth.read_bytes()
        if any(sha256(data).hexdigest()!=report['sha256'][p.name] for p,data in [(pred,raw),(truth,truth_raw)]):
            raise ValueError('archive digest differs')
        g=json.loads(gzip.decompress(raw))
        caller=json.loads(truth_raw)['caller']
        op=[(at,rec) for at,(event,rec) in g['events'] if event=='finish' and rec[0]==g['metadata']['token']]
        (finish_observer,(_,finish_source)),=op
        (card,)= [rec for _,(event,rec) in g['events'] if event=='card']
        first_received_completion=min(arrival for arrival,arm,mode,_,row in g['deliveries'] if
            (arm,mode)==('registered','full') and row['reason']=='task_completed')
        for arrival,arm,mode,issued,row in g['deliveries']:
            tick=row['tick_ns']
            if (arm,mode)!=('registered','full') or not (caller['after_send']<=tick<caller['returned']) or len(row['phases'])!=1:
                continue
            all_known+=1
            if arrival>=caller['returned']:
                late.append({'session':i,'late_from_return_ns':arrival-caller['returned'],
                    'source_age_ns_at_receipt':arrival-row['snapshot_ns'],
                    'age_within_limit':arrival-row['snapshot_ns']<=plan['max_age_ms']*1_000_000,
                    'source_card_still_valid':card['start']<=arrival<card['end'],
                    'producer_completion_known_before_consumer_received':finish_observer<arrival,
                    'service_completed_before_consumer_received':finish_source<arrival,
                    'prior_output_at_consumer_already_confirmed_completion':first_received_completion<arrival})
    return {'known_singleton_ticks':all_known,'late_receipts':late,
        'direct_finish_receipts_logged_by_consumer':0,
        'preventable_via_direct_source_if_delivered_before_use_bounds':[0,sum(r['service_completed_before_consumer_received'] for r in late)],
        'preventable_via_observer_relay_if_delivered_before_use_bounds':[0,sum(r['producer_completion_known_before_consumer_received'] for r in late)],
        'actual_prevented_by_new_guard':None}


if __name__=='__main__':
    print(json.dumps(audit_archived_receipts(Path(__file__).parent),indent=2))
