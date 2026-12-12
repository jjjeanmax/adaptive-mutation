"""Passively bind the current child operation to a stable, opaque parent."""
from workflow_phase_guard.estimator import Guard, LOCAL_PROFILE
from workflow_phase_review.relation import PHASES


class Observer:
    def __init__(self, metadata, arm, age_ns):
        self.meta = metadata
        self.arm = arm
        self.age_ns = age_ns
        self.child = None
        self.guards = []
        self.used = set()

    def ingest(self, event):
        if (event['sid'], event['parent_task']) != (self.meta['sid'], self.meta['parent_task']):
            raise ValueError('foreign parent')
        received = event['available_ns']
        token = event['child']
        if event['kind'] == 'enroll':
            if token in self.used:
                raise ValueError('reused child')
            self.used.add(token)
            self.child = token
            permit = event['facility']
            if permit not in ('restricted', 'general'):
                raise ValueError('unknown public scope')
            tickets = ('routine', 'exercise')
            prior = PHASES
            if self.arm == 'permit_as_purpose':
                tickets = ('exercise',) if permit == 'restricted' else ('routine',)
                prior = ('q3', 'q5') if permit == 'restricted' else ('q0',)
            elif self.arm != 'queue_only' and permit == 'restricted':
                prior = ('q0', 'q3', 'q5')
            self.guards = []
            for ticket in tickets:
                guard = Guard('file-service', event['sid'], self.meta['epoch'], self.meta['scope'],
                              self.meta['clock_domain'], token, max_age_ns=self.age_ns,
                              evidence_profile=LOCAL_PROFILE, context_phases=prior)
                status = guard.card(binding=guard.binding, task_token=token, ticket=ticket,
                                    mechanisms=('inventory', 'readout'), start_ns=event['source_ns'],
                                    end_ns=event['expiry_ns'], available_ns=received, work_token=token)
                if status != 'queued':
                    raise ValueError(status)
                self.guards.append(guard)
        elif token != self.child:
            raise ValueError('source sent event outside enrolled child')
        elif event['kind'] == 'snapshot':
            if self.arm == 'context_only':
                return
            for guard in self.guards:
                status = guard.snapshot(binding=guard.binding, source_ns=event['source_ns'],
                                        revision=event['revision'], items=event['items'], available_ns=received)
                if status != 'queued':
                    raise ValueError(status)
        elif event['kind'] == 'finish':
            for guard in self.guards:
                status = guard.finish(binding=guard.binding, task_token=token,
                                      source_ns=event['source_ns'], available_ns=received)
                if status != 'queued':
                    raise ValueError(status)
        else:
            raise ValueError('unrecognized public source event')

    def decide(self, tick):
        if not self.guards:
            return {'child': None, 'phases': list(PHASES), 'reasons': ['no_enrollment']}
        rows = [guard.decide(tick) for guard in self.guards]
        return {'child': self.child, 'phases': [q for q in PHASES if any(q in r['phases'] for r in rows)],
                'reasons': [r['reason'] for r in rows]}
