"""Binary work-state output at every enrolled tick from a pinned FD2 model."""
import argparse
from collections import deque
from dataclasses import dataclass
import json
from pathlib import Path
import re

import numpy as np
from scipy.special import expit

from .admission import CODES, MAX_SAMPLE_AGE_NS, _samples, load_partition, require
from .study import digest, evaluate, read, sealed, session, write
from .training import load_model, probabilities


PROFILE = 'fd2-continuous-v1'
SCHEMA = 'W5-linux-process-fd-position-v2'
SCHEDULE = tuple(range(15_000_000, 315_000_001, 15_000_000))
COUNTS = ('a', 'b', 'a_progress', 'b_progress')


def implementation_pins():
    files = ('continuous_v1.py', 'continuous_replay_v1.py', 'admission.py', 'study.py',
             'head.py', 'dataset.py', 'training.py')
    return {f: digest(Path(__file__).with_name(f)) for f in files}


def train_prevalence(artifact):
    support = artifact['TRAIN_support']
    return {c: support[c]['positive_ticks'] / support[c]['known_eligible_ticks'] for c in CODES}


def select_threshold(cells, absent_sessions):
    """Apply the registered session budget on POLICY; coverage is one by design."""
    best = None
    for grid in range(21):
        threshold = grid / 20
        metric = evaluate(((sid, truth, int(score >= threshold)) for sid, truth, score in cells),
                          absent_sessions)
        supported = metric['active'] > 0 and metric['absent_sessions'] > 0
        excess = max(0, 20 * metric['false_sessions'] - metric['absent_sessions'])
        feasible = supported and excess == 0
        rank = (feasible, -excess, metric['hits'], metric['correct'], -metric['false_sessions'], -grid)
        if best is None or rank > best[0]:
            best = rank, {'threshold': threshold, 'budget_feasible': feasible,
                          'support_available': supported, 'policy_metrics': metric}
    return best[1]


def freeze(root, original_policy_sha256, output):
    """Reuse the fixed calibration; select only on the old POLICY, never TEST."""
    root = Path(root)
    original = sealed(root, original_policy_sha256)
    model = load_model(root/'w5-model.json', original['model_sha256'])
    artifact = model.record()
    data = load_partition(root, 'POLICY', with_truth=True)
    require(data.sha256 == original['POLICY_dataset_sha256'], 'original POLICY data changed')
    record = data.record()
    require(record['provenance']['run_id'], 'training run identity missing')
    prevalence = train_prevalence(artifact)
    scores = probabilities(model, data)
    policies = {}
    for c in CODES:
        cells = [(session(r), r['Y'][c], scores[r['tick_id']][c] if r['source_eligible'] else prevalence[c])
                 for r in record['rows']]
        policies[c] = select_threshold(cells, set(record['provenance']['absent_sessions_by_code'][c]))
    value = {'profile': PROFILE, 'source_profile': SCHEMA, 'model_sha256': model.sha256,
             'original_policy_sha256': original_policy_sha256,
             'TRAIN_dataset_sha256': artifact['TRAIN_dataset_sha256'],
             'POLICY_dataset_sha256': data.sha256, 'development_run_id': record['provenance']['run_id'],
             'development_registration_sha256': original['registration_sha256'],
             'max_sample_age_ns': MAX_SAMPLE_AGE_NS, 'threshold_grid': [g/20 for g in range(21)],
             'decision_rule': 'point = int(score >= threshold); fresh W5 or TRAIN known-eligible prevalence',
             'train_prevalence': prevalence, 'codes': policies, 'implementation_sha256': implementation_pins()}
    write(Path(output), value)
    return digest(Path(output))


@dataclass(frozen=True)
class Binding:
    run_id: str
    group: int
    sid: str
    boot: str
    clock: str
    pid: int
    pid_start: int
    origin_ns: int


class Enrollment:
    """Public signed-off schedule. Caller supplies its independently verified digest."""
    def __init__(self, path, sha256):
        path = Path(path)
        require(digest(path) == sha256, 'registration digest mismatch')
        reg = read(path)
        require(reg['profile'] == SCHEMA and reg['clock'] == 'CLOCK_MONOTONIC',
                'source schema or reference clock mismatch')
        require(all(type(reg[k]) is str and reg[k] for k in ('run_id','boot')),
                'missing capture identity')
        require(type(reg['registered_ns']) is int and reg['registered_ns'] >= 0,
                'registration time missing')
        self.sha256 = sha256
        self.registered_ns = reg['registered_ns']
        self.run_id, self.boot, self.clock = reg['run_id'], reg['boot'], reg['clock']
        self.sessions = {}
        self.groups = {}
        for g in reg['groups']:
            if g['split'] == 'QUAL':
                continue
            i = g['group']
            require(type(i) is int and i >= 0 and i not in self.groups, 'repeated or invalid group')
            self.groups[i] = g['split']
            for entry in g['sessions']:
                sid = entry['sid']
                require(isinstance(sid, str) and re.fullmatch('[a-f0-9]{32}', sid)
                        and sid not in self.sessions, 'repeated or invalid registered session')
                require(tuple(entry['tick_offsets_ns']) == SCHEDULE, 'unexpected decision grid')
                self.sessions[sid] = i

    def validate(self, binding):
        require(isinstance(binding, Binding)
                and (binding.run_id, binding.boot, binding.clock) == (self.run_id,self.boot,self.clock)
                and binding.sid in self.sessions and self.sessions[binding.sid] == binding.group
                and type(binding.group) is int and type(binding.pid) is int and binding.pid > 0
                and type(binding.pid_start) is int and binding.pid_start >= 0
                and type(binding.origin_ns) is int and binding.origin_ns > self.registered_ns,
                'worker binding or enrollment mismatch')


class ContinuousFD2:
    """Pinned inference parameters; a distinct state object per enrolled process."""
    def __init__(self, model_path, model_sha256, policy_path, policy_sha256):
        policy_path = Path(policy_path)
        require(digest(policy_path) == policy_sha256, 'continuous policy digest mismatch')
        policy = read(policy_path)
        require(policy['profile'] == PROFILE and policy['source_profile'] == SCHEMA and
                policy['implementation_sha256'] == implementation_pins() and
                policy['model_sha256'] == model_sha256 and policy['max_sample_age_ns'] == MAX_SAMPLE_AGE_NS,
                'continuous policy or implementation mismatch')
        model = load_model(model_path, model_sha256).record()
        require(policy['TRAIN_dataset_sha256'] == model['TRAIN_dataset_sha256']
                and policy['train_prevalence'] == train_prevalence(model),
                'TRAIN prevalence or normalization source mismatch')
        self.prevalence = policy['train_prevalence']
        self.thresholds = {c: policy['codes'][c]['threshold'] for c in CODES}
        require(all(type(v) in (float,int) and v in [g/20 for g in range(21)]
                    for v in self.thresholds.values()), 'invalid binary threshold')
        self.budget_feasible = {c: policy['codes'][c]['budget_feasible'] for c in CODES}
        self.policy_sha256, self.model_sha256 = policy_sha256, model_sha256
        self.mean = np.asarray(model['scaler']['mean'])
        self.scale = np.asarray(model['scaler']['scale'])
        self.weight = {c: np.asarray(model['heads'][c]['coefficients']) for c in CODES}
        self.intercept = {c: model['heads'][c]['intercept'] for c in CODES}
        self.temperature = model['calibration']['temperatures']
        self.enrolled_sessions = set()
        self.enrolled_workers = set()

    def enroll(self, registration, binding):
        registration.validate(binding)
        sid = (binding.run_id, binding.sid)
        worker = (binding.boot, binding.pid, binding.pid_start)
        require(sid not in self.enrolled_sessions and worker not in self.enrolled_workers,
                'session or process generation already enrolled')
        self.enrolled_sessions.add(sid)
        self.enrolled_workers.add(worker)
        return Session(self, binding)

    def measured_scores(self, sample):
        vector = np.array([v for k in COUNTS for v in (sample[k],1.)])
        z = (vector-self.mean)/self.scale
        return {c: float(expit((z @ self.weight[c] + self.intercept[c])/self.temperature[c]))
                for c in CODES}


class Session:
    def __init__(self, estimator, binding):
        self.estimator, self.binding = estimator, binding
        self.pending = deque()
        self.current = None
        self.last_received = None
        self.next_index = 0

    def receive(self, binding, sample):
        """One receipt from the enrolled producer on its recorded monotonic clock."""
        require(binding == self.binding, 'reading for another process or session')
        lower = self.binding.origin_ns if self.last_received is None else self.last_received
        _samples({'samples': [sample]}, (lower, sample['received_ns']))
        require(self.last_received is None or sample['received_ns'] > self.last_received,
                'duplicate or reordered observation')
        require(not self.next_index or sample['received_ns'] >= self.binding.origin_ns + SCHEDULE[self.next_index-1],
                'new receipt backdated before an issued decision')
        self.last_received = sample['received_ns']
        self.pending.append({k:sample[k] for k in (*COUNTS,'ok','received_ns')})

    def decide(self, tick_ns):
        b, e = self.binding, self.estimator
        require(type(tick_ns) is int and self.next_index < len(SCHEDULE)
                and tick_ns == b.origin_ns + SCHEDULE[self.next_index], 'expected next registered tick')
        while self.pending and self.pending[0]['received_ns'] < tick_ns:
            self.current = self.pending.popleft()
        self.next_index += 1
        sample = self.current
        age = None if sample is None else tick_ns-sample['received_ns']
        if sample is None:
            gap = 'no_received_sample'
        elif not sample['ok']:
            gap = 'descriptor_sample_failed'
        elif age > MAX_SAMPLE_AGE_NS:
            gap = 'stale_sample'
        else:
            gap = None
        probabilities = e.measured_scores(sample) if gap is None else dict.fromkeys(CODES)
        decision_scores = probabilities if gap is None else e.prevalence
        return {'tick_id': f'g{b.group:03d}/{b.sid}/{tick_ns}',
                'point': {c:int(decision_scores[c] >= e.thresholds[c]) for c in CODES},
                'measured_probability': probabilities, 'age_ns': age, 'reason': gap,
                'decision_basis': 'fresh_w5' if gap is None else 'train_prevalence',
                'assumed_prevalence': dict(e.prevalence) if gap is not None else None,
                'policy_budget_feasible': dict(e.budget_feasible)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Freeze binary thresholds using original FD2 POLICY')
    parser.add_argument('development_root', type=Path)
    parser.add_argument('--original-policy-sha', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps({'policy_sha256': freeze(args.development_root, args.original_policy_sha, args.output)}))
