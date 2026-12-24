"""Passive frozen shares candidate. Read local measurements, never issue actions.

The original replay always takes argmax, including empty windows. The additional
unobserved flag must be retained for evaluation. This is not a calibrated score.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
import numpy as np
from phase_observations import FEATURES, ObservationStream, observe

ARTIFACT = HERE/'phase_shares81.json'
KINDS = ('http', 'auth', 'flow')


def sha(path):
    return hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def require(value):
    if not value:
        raise ValueError('incompatible model, input or reproduction')


def export(model):
    scale, clf = model.model
    require(list(clf.classes_) == list(range(6)))
    data = dict(kind='lab02.relative.v1', schema=sha(LAB/'phase_observations.py'),
                train='r05 train only', features=list(FEATURES),
                mean=scale.mean_.tolist(), scale=scale.scale_.tolist(),
                weights=clf.coef_.tolist(), bias=clf.intercept_.tolist())
    with ARTIFACT.open('x', encoding='utf8', newline='\n') as f:
        json.dump(data, f, sort_keys=True, indent=1, allow_nan=False)
        f.write('\n')


class Frozen:
    def __init__(self, path, digest):
        raw = path.read_bytes().replace(b'\r\n', b'\n')
        require(hashlib.sha256(raw).hexdigest() == digest)
        data = json.loads(raw)
        require(data['features'] == list(FEATURES) and data['kind'] == 'lab02.relative.v1'
                and data['schema'] == sha(LAB/'phase_observations.py'))
        for key, shape in (('mean', (len(FEATURES),)), ('scale', (len(FEATURES),)),
                           ('weights', (6, len(FEATURES))), ('bias', (6,))):
            a = np.asarray(data[key], dtype=float)
            require(a.shape == shape and np.isfinite(a).all())
            a.setflags(write=False)
            setattr(self, key, a)
        require((self.scale > 0).all())
        self.stream = ObservationStream()
        self.recovering = {}

    def cut(self, scope, end, samples, sources):
        require(type(sources) is dict and set(sources) == set(KINDS) and
                all(type(s) is bool for s in sources.values()))
        if not all(sources.values()):
            self.stream.cut(scope, end, [])
            self.recovering[scope] = 2
            return dict(reason='incomplete_sources', possible=list(range(6)), top=None)
        _, row, observed = self.stream.cut(scope, end, samples)
        if self.recovering.get(scope, 0):
            self.recovering[scope] -= 1
            return dict(reason='recovering', possible=list(range(6)), top=None)
        features = np.array([row[k] for k in FEATURES])
        scores = self.weights @ ((features - self.mean) / self.scale) + self.bias
        q = int(np.argmax(scores))
        return dict(reason='observed' if observed else 'empty_window',
                    possible=[q] if observed else list(range(6)), top=q)


def verify_without_training(root, digest):
    """Compare every run against the committed totals without refitting."""
    from phase_replay.replay import GRID, runs, stream, targets, PROFILES
    expected = json.loads((LAB/'phase_replay'/'result.json').read_bytes())
    model = Frozen(ARTIFACT, digest)
    held = runs(root, 'r06')
    for profile in PROFILES:
        cm, effective = np.zeros((6, 7), int), np.zeros((6, 7), int)
        truth = expected[profile]
        for r, summary in zip([r for r in held if r['profile'] == profile], truth['per_run']):
            require(summary['run_id'] == r['run_id'])
            scope = ('archive', r['run_id'])
            events, j, guesses = stream(r), 0, []
            sources = {k: r['source_status'].get(k) == 'available' for k in KINDS}
            for end in GRID:
                start = j
                while j < len(events) and events[j][0] < end:
                    j += 1
                guesses.append(model.cut(scope, end, events[start:j], sources))
            model.stream.close(scope)
            correct = 0
            for (q, _), row in zip(targets(r, GRID), guesses):
                cm[q, row['top']] += 1
                effective[q, row['top'] if len(row['possible']) == 1 else 6] += 1
                correct += int(q == row['top'])
            require(summary['shares'] == [correct, 0])
        require(cm.tolist() == truth['methods']['shares']['all']['confusion'])
        print(profile, int(cm.sum()), int(cm.trace()), int(effective.trace()),
              int(effective[:, 6].sum()), int(effective[:, :6].sum()-effective.trace()))


def reproduce(root, write):
    from phase_replay.replay import GRID, runs, stream, train, threadpool_limits, project
    with threadpool_limits(limits=1):
        models, test, _ = train(runs(root, 'r05'))
        model = models['shares']
        if write:
            export(model)
        digest = sha(ARTIFACT)
        frozen = Frozen(ARTIFACT, digest)
        total = empty = 0
        for record in test + runs(root, 'r06'):
            events = stream(record)
            x = [(None, z[1]) for z in project(events, GRID)]
            baseline = model.predict(x)
            scope = ('archive', 'aggregate')
            j = 0
            for end, expected in zip(GRID, baseline):
                start = j
                while j < len(events) and events[j][0] < end:
                    j += 1
                item = frozen.cut(scope, end, events[start:j], dict.fromkeys(KINDS, True))
                require(item['top'] == expected)
                total += 1
                empty += int(item['reason'] == 'empty_window')
            frozen.stream.close(scope)
        require(total == 30240)
        print(digest, 'identical argmax', total, 'including empty', empty)


def run(digest):
    """One explicit frame per scope per cut. No labels or paths in the output."""
    frozen = Frozen(ARTIFACT, digest)
    for line in sys.stdin:
        data = json.loads(line)
        require(set(data) == {'session', 'task', 'end_s', 'events', 'sources'})
        scope = data['session'], data['task']
        result = frozen.cut(scope, data['end_s'], [observe(e) for e in data['events']],
                            data['sources'])
        # Never deliver the forced diagnostic label on an unobserved window.
        if result['reason'] != 'observed':
            result['top'] = None
        print(json.dumps(dict(session=scope[0], task=scope[1], end_s=data['end_s'],
                              **result), allow_nan=False), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--replay', type=Path)
    group.add_argument('--predict', metavar='ARTIFACT_SHA256')
    group.add_argument('--verify', type=Path)
    parser.add_argument('--export', action='store_true')
    args = parser.parse_args()
    if args.replay:
        reproduce(args.replay, args.export)
    elif args.verify:
        require(not args.export)
        verify_without_training(args.verify, 'f97435bf6d5f4ea041afc89bf0bcfabc3be0e874983999e9cb2ee80696cd1b89')
    else:
        require(not args.export)
        run(args.predict)
