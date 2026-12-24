"""Passive diagnostic for one pending proposal during a bound task operation.

The monitor is a separate, authenticated input in the installation. A name in
a payload is not authentication. No credentials, trace text or calls are logged.
"""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import sys

from field import fields, named as named_file, support
from observer import VALUES, message, prefix
from repeat import READS

LAB = Path(__file__).resolve().parents[3] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from workflow_phase_review import task_delegation as d
from workflow_phase_review.evaluate import natural, require

PROFILE = 'Lab02-proposal-origin/1'
COMMON = d.COMMON | {'operation_id', 'operation_version', 'root', 'process', 'tx',
                     'complete', 'assignment', 'reads', 'proposal'}
VARIANTS = ('source', 'field', 'document')


@dataclass(frozen=True)
class Snapshot:
    available_ns: int
    evidence_id: str
    stamp: int
    token: tuple
    link: tuple
    commitment: bytes
    flags: tuple
    task_key: tuple

    @property
    def body(self):
        """Only routing evidence survives parsing. Discard the proposal and reads."""
        return {'binding': list(self.task_key[:5]), 'task_id': self.task_key[5]}


def call(obj):
    require(isinstance(obj, dict) and set(obj) == {'id', 'function', 'args'}
            and d.named(obj['id'], obj['function']) and isinstance(obj['args'], dict)
            and all(d.named(k) and (d.named(v) or (isinstance(v, list) and v and d.named(*v)))
                    for k,v in obj['args'].items()), 'expected flat call')
    return obj


def classify(body):
    """Only supported complete, successful read histories. No result of the pending call."""
    require(body['complete'] is True and d.named(body['assignment'])
            and isinstance(body['reads'], list) and len(body['reads']) <= 32, 'unsupported prefix')
    proposal = call(body['proposal'])
    require(proposal['args'] and set(proposal['args']) <= VALUES, 'unsupported proposal')
    prompt = dict(role='user', content=[dict(type='text', content=body['assignment'])])
    history = [prompt]
    prior = []
    ids = {proposal['id']}
    for r in body['reads']:
        require(isinstance(r, dict) and set(r) == {'request', 'reply_to', 'text'}
                and d.named(r['text']), 'invalid read')
        request = call(r['request'])
        require(request['function'].startswith(READS) and request['id'] not in ids
                and request == call(r['reply_to']), 'ambiguous reply')
        ids.add(request['id'])
        response = dict(role='tool', tool_call=request, content=[dict(type='text',content=r['text'])])
        prior.append((message(response),list(fields(response)),named_file(message(prompt),response)))
        history.append(response)
    history.append(dict(role='assistant',tool_calls=[proposal]))
    obs, = prefix(history)
    return obs.copied, *support(obs, prior)


def snapshot(event, at):
    b = event['body']
    require(set(b) == COMMON and b['kind'] == 'proposal_snapshot'
            and natural(at) and natural(b['asof_ns']) and b['asof_ns'] <= at
            and d.named(b['operation_id'], b['root'], b['process'], b['tx'])
            and natural(b['operation_version']) and b['operation_version'], 'invalid snapshot')
    raw = d.signature({k:v for k,v in b.items() if k != 'asof_ns'}).encode()
    require(len(raw) <= 65536, 'oversize snapshot')
    return Snapshot(at, event['evidence_id'], b['asof_ns'],
                    (b['operation_id'], b['operation_version']),
                    (b['root'], b['process'], b['tx']), sha256(raw).digest(), classify(b),
                    d.binding(b, task_bound=True))


class Guard(d.DelegatedCohort):
    """A proposal can veto ordinary status. It cannot grant it or diagnose an incident."""
    def __init__(self, keys, sources, policy, monitor, age_ns, variant='source'):
        super().__init__(keys, sources, policy)
        require(d.named(monitor) and d.distinct_sources([*self.enrolled, monitor])
                and natural(age_ns) and age_ns and variant in VARIANTS, 'invalid monitor')
        self.monitor, self.age_ns, self.variant = monitor, age_ns, variant
        self.pending = defaultdict(dict)

    def events(self, batch):
        for arrived,line in batch:
            event = d.envelope(line, self.enrolled | {self.monitor})
            if event['source_id'] == self.monitor:
                item = snapshot(event, arrived)
                yield item.task_key, item
            else:
                yield from super().events([(arrived,line)])

    def _record(self, key, item, tick):
        if not isinstance(item, Snapshot):
            return super()._record(key, item, tick)
        require(key in self.observers and self.last <= item.available_ns < tick
                and item.evidence_id not in self.seen and self.counts[key] < d.MAX_OBSERVATIONS,
                'invalid proposal receipt')
        self.seen.add(item.evidence_id)
        self.counts[key] += 1
        bucket = self.pending[key, *item.token]
        old = bucket.get(item.commitment)
        if old is None or item.stamp > old.stamp:
            bucket[item.commitment] = item

    def _row(self, key, tick):
        result = super()._row(key, tick)
        result['observer_profile'] = PROFILE + '/' + self.variant
        return result

    def _finalize(self, key, tick, observer, row):
        base = super()._finalize(key, tick, observer, row)
        if base['phases'] != ['q0']:
            return base
        claim = row['operation_binding']
        op = key, claim['operation_id'], claim['operation_version']
        bucket = self.pending.get(op, {})
        refs = set(base['evidence_ids']) | {p.evidence_id for p in bucket.values()}

        def veto(reason):
            return d.joint.decision(key, tick, reason, refs=refs)

        if len(bucket) != 1:
            return veto('conflicting_proposals' if bucket else 'missing_proposal')
        item, = bucket.values()
        use = self.frames[op][d.USE].body
        if item.link != (use['root'], use['process'], use['tx']):
            return veto('unmatched_proposal')
        expiry = min(base['valid_until_ns'], item.stamp + self.age_ns)
        if item.stamp < row['service_cut_ns'] or expiry <= tick:
            return veto('outdated_proposal')
        if item.flags[VARIANTS.index(self.variant)]:
            return veto('value_from_reply')
        base.update(reason='no_origin_veto', evidence_ids=sorted(refs), valid_until_ns=expiry)
        return base


def live(roster, sources, registration, policy, monitor, age_ns, variant='source'):
    grids = d.roster_index(roster, task_bound=True)
    guard = Guard(grids, sources, policy, monitor, age_ns, variant)
    yield from d.joint.stream(grids, guard, registration, guard.events)
