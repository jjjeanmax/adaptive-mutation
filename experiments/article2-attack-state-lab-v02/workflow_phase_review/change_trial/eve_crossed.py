"""Prequential transfer of frozen rates to a full factorial set of synthetic tasks."""
from collections import Counter
from fractions import Fraction
from functools import partial
from pathlib import Path
from random import Random

from . import eve_prefix as trial, eve_prefix_score as archive
from .run import digest, encode, require

PLAN = '923c9fd628f7c2fdb5b46420c68cc6dd29bf9b7e'
TRAIN = Path(__file__).with_name('eve_prefix_measured')
PIN = '81f921f05a749a511d5167487a97311314ed5d4193f4a1c9f169e1569ded1278'
CASES = tuple('_'.join([mode, declaration, sensor]) for mode in ('stable', 'switch')
              for declaration in ('direct', 'invert', 'missing') for sensor in ('direct', 'lost', 'foreign'))


def schedule():
    jobs = [(1, count, case, resource, policy) for count in range(3) for case in CASES
            for resource in ('directory', 'file') for policy in trial.POLICIES]
    Random(211917).shuffle(jobs)
    yield from jobs


def adapt(pair, lane):
    row = pair[lane]
    _, declared, sensed = row['condition'].split('_')
    record, probe = row['reservation'], row['probe']
    if declared == 'invert':
        record = dict(record, stream={'count': 'buffer', 'buffer': 'count'}[record['stream']])
    if declared == 'missing':
        record = None
    if sensed == 'foreign':
        probe = pair[1-lane]['probe']
    if sensed == 'lost':
        probe = None
    return record, probe


def features(decision):
    resource = decision['request']['resource']
    declared, prefix = [decision['methods'][m]['use'] for m in ('declaration', 'prefix')]
    return dict(base=(), declaration=(resource, declared), prefix=(resource, prefix),
                joint=(resource, declared, prefix))


class Forecast:
    PLAN = PLAN
    CASES = CASES
    schedule = staticmethod(schedule)

    def __init__(self):
        raw = (TRAIN/'summary.json').read_bytes()
        require(digest(raw) == PIN and encode(archive.score(TRAIN)) == raw, 'development archive changed')
        truth = {r['operation']: r['stored'] for r in archive.s.read(TRAIN/'final.jsonl')}
        self.support, self.stored = Counter(), Counter()
        self.seen = set()
        for row in archive.s.read(TRAIN/'raw.jsonl'):
            self.seen.update(row['request'][k] for k in ('session', 'task', 'operation'))
            if row['policy'] != 'control':
                continue
            outcome = truth[row['request']['operation']]
            for name, signature in features(row['decision']).items():
                self.support[name, signature] += 1
                self.stored[name, signature] += outcome
        require(self.support['base', ()] == 168 and self.stored['base', ()] == 84, 'wrong training split')

    def predict(self, decision):
        result = {}
        for name, signature in features(decision).items():
            n, k = self.support[name, signature], self.stored[name, signature]
            result[name] = dict(n=n, k=k, p=str(Fraction(k+1, n+2)))
        return result

    def decide(self, pair, lane, tick):
        row = trial.decide(pair, lane, tick, adapter=adapt)
        require(self.seen.isdisjoint(row['request'][k] for k in ('session', 'task', 'operation')),
                'overlap with training')
        return dict(row, forecast=self.predict(row))


def execute(folder, dmz, internal):
    collector = partial(trial.collect, design=Forecast())
    trial.p.execute(folder, dmz, internal, prefix_trial=collector)
