#!/usr/bin/env python3
"""Independent acquisition with a frozen r05 model. No fitting or model selection.

Four matched variants run on the SAME label-free live feed. The existing r05
collector, feature builder and estimator are retained. This is still one process,
loopback HTTP and provisioned access, not a production attack detector.
"""
from __future__ import annotations
import argparse
import dataclasses
import hashlib
import json
import math
import platform
import random
import shutil
import sys
import time
import traceback
from pathlib import Path
import numpy as np
import scipy
import sklearn
from method import Settings, Estimator, load_observation, windows, labels, metrics
from online import OnlineObserver, wait_until
from testbed import Testbed
from design import mutation_fraction
from diagnostics import transitions, mutation_coverage
from final_stats import from_confusion, paired_interval

HERE = Path(__file__).resolve().parent
MODEL_SHA = '79f1718de454bb5322161519951da608d2bf565dbbd5a91c737daada23c128e7'
METHODS = ('P1-reaction', 'P0-matched', 'B1-reaction-gated', 'B1-base-gated')
CONDITIONS = {'full': ((), 0.0), 'no_auth': (('auth',), 0.0),
              'no_flow': (('flow',), 0.0), 'delay_0.15s': ((), .15),
              'no_sources': (('http', 'auth', 'flow'), 0.0)}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write(path, data):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive writes: repeated evaluation never silently replaces prior evidence.
    with path.open('x', encoding='utf-8') as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')


def find_model(explicit=None):
    candidates = ([Path(explicit)] if explicit else [HERE/'frozen_r05_models.json'] + sorted(
        (HERE/'results').glob('*/models.json')) + sorted(Path('/data').glob('*/models.json')))
    for p in candidates:
        if p.is_file() and digest(p) == MODEL_SHA:
            return p
    raise ValueError('Original r05 models.json not found or SHA-256 differs. '
                     'Keep the previous results and use --models PATH. Expected '+MODEL_SHA)


def load_models(path):
    if digest(path) != MODEL_SHA:
        raise ValueError('Frozen r05 model hash mismatch; do not substitute a refitted model.')
    model = read(path)
    s = Settings(**model['P1-reaction_settings'])
    if (s.horizon, s.lambda_max, s.theta_u, s.theta_m, s.confirmations, s.weight_rule) != (
            4.0, .60, .35, .05, 1, 'constant'):
        raise ValueError('Unexpected main profile.')
    return model


def estimators(model):
    s = Settings(**model['P1-reaction_settings'])
    a = model['A0_global']; b0 = model['b0']
    output = {}
    for name in METHODS:
        context = name in ('P1-reaction', 'B1-reaction-gated')
        # lambda=1 removes the previous-window contribution. L=1 and the same
        # confidence/margin thresholds preserve the abstention policy.
        chosen = dataclasses.replace(s, lambda_max=1.0) if name.startswith('B1-') else s
        output[name] = Estimator(load_observation(model['context' if context else 'base']),
                                 a, a, b0, chosen, 'P1-reaction' if context else 'P0')
    return output


class FinalObserver(OnlineObserver):
    def __init__(self, snapshot, clock, duration, model, step, order_offset=0):
        super().__init__(snapshot, clock, duration, model, step)
        self.estimators = estimators(model)
        self.output = {name: [] for name in METHODS}
        self.horizon = model['P1-reaction_settings']['horizon']
        self.offset = order_offset % len(METHODS)

    def _loop(self):
        count = int(math.floor((self.duration+1e-10)/self.h))
        for k in range(count):
            boundary = (k+1)*self.h
            if not wait_until(self.cancel_event, self.clock, boundary):
                return
            begin = self.clock(); snapshot = self.snapshot()
            if set(snapshot) & {'truth', 'scenario', 'clients', 'actor'}:
                raise ValueError('Reference information leaked into the observer.')
            snapshot['observation_end_s'] = boundary
            row = windows(snapshot, self.h, self.horizon)[k]
            self.feature_rows.append(row)
            feature_ms = (self.clock()-begin)*1000
            offset = (k+self.offset) % len(METHODS)
            order = METHODS[offset:]+METHODS[:offset]
            for position, name in enumerate(order):
                started = self.clock()
                result = self.estimators[name].step(row)
                result.pop('decision_replay_s', None)
                result.update(decision_online_s=self.clock(), evaluation_started_s=started,
                              feature_ms=feature_ms,
                              scheduler_lag_ms=max(0, begin-boundary)*1000,
                              evaluation_position=position,
                              measurement='online_common_clock_four_matched_variants')
                self.output[name].append(result)


def replay_all(rows, model):
    engines = estimators(model)
    return {name: [engine.step(row) for row in rows] for name, engine in engines.items()}


def protocol(smoke=False):
    p = read(HERE/'FINAL_PROTOCOL.json')
    if p['schema_version'] != 1 or p['model_sha256'] != MODEL_SHA or p['window_s'] != .2:
        raise ValueError('Invalid final protocol.')
    if smoke:
        p = dict(p, purpose='technical_smoke_not_independent_evidence',
                 seed=90110061, repeats_per_scenario=1, duration_s=6.0,
                 stage_seconds=.5, action_interval=.025, episode_rest=.2,
                 profiles=[{'name': 'smoke', 'action_interval': .025,
                            'legit_interval': .025}], bootstrap_replicates=100)
    return p


def make_plan(p):
    rng = random.Random(p['seed']); used = set(); plan = []
    for profile in p['profiles']:
        for scenario in range(6):
            for repetition in range(p['repeats_per_scenario']):
                # Separate domain from all r05 seeds, which were below 2**30.
                seed = rng.randrange(2**40, 2**50)
                while seed in used:
                    seed = rng.randrange(2**40, 2**50)
                used.add(seed)
                fraction, slot = mutation_fraction(seed+921117, repetition, 3)
                family = f"{profile['name']}-S{scenario}-{repetition:03d}"
                for mode in ('static', 'mutated'):
                    plan.append({'run_id': 'final-'+family+'-'+mode, 'family': family,
                                 'profile': profile['name'], 'scenario': scenario, 'mode': mode,
                                 'seed': seed, 'repetition': repetition, 'mutation_stratum': slot,
                                 'planned_mutation_s': fraction*p['duration_s'] if mode=='mutated' else None,
                                 'action_interval': profile['action_interval'],
                                 'legit_interval': profile['legit_interval'],
                                 'order_offset': (scenario+repetition) % len(METHODS)})
    rng.shuffle(plan)
    return plan


def source_files():
    # Include all calculation sources and tests, but never previous results or credentials.
    return sorted(p for p in HERE.rglob('*') if p.is_file()
                  and not set(p.relative_to(HERE).parts) & {'results', '.venv', '__pycache__', '.git', 'state'}
                  and p.name != 'frozen_r05_models.json'
                  and (p.suffix in ('.py', '.json', '.yaml', '.txt', '.sh') or p.name in ('Dockerfile', '.dockerignore')))


def prepare(out, model_path, smoke):
    model = load_models(model_path); p = protocol(smoke); plan = make_plan(p)
    out.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(model_path, out/'models.json')
    write(out/'protocol.json', p); write(out/'plan.json', plan)
    hashes = {}
    for source in source_files():
        relative = str(source.relative_to(HERE)); target = out/'source_snapshot'/relative
        target.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(source, target)
        hashes[relative] = digest(source)
    write(out/'freeze.json', {'protocol_sha256': digest(out/'protocol.json'),
                             'plan_sha256': digest(out/'plan.json'), 'model_sha256': MODEL_SHA,
                             'code_sha256': hashes,
                             'created_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                             'note': 'Local record; not independent timestamp certification.'})
    write(out/'environment.json', {'python': sys.version, 'platform': platform.platform(),
                                  'numpy': np.__version__, 'scipy': scipy.__version__,
                                  'sklearn': sklearn.__version__,
                                  'docker_daemon_verified_by_python': False,
                                  'execution': 'loopback_services_one_process',
                                  'clock': 'common_monotonic', 'retraining': False})
    return model, p, plan


def verify_freeze(root):
    frozen = read(root/'freeze.json')
    for name in ('protocol', 'plan', 'model'):
        path = root/('models.json' if name=='model' else name+'.json')
        if digest(path) != frozen[name+'_sha256']:
            raise ValueError('Frozen file changed: '+str(path))
    if frozen['model_sha256'] != MODEL_SHA:
        raise ValueError('Unknown frozen model.')
    for relative, expected in frozen['code_sha256'].items():
        if digest(root/'source_snapshot'/relative) != expected or digest(HERE/relative) != expected:
            raise ValueError('Source changed; run the saved source_snapshot: '+relative)


def acquire(out, model_path, smoke=False):
    model, p, plan = prepare(out, model_path, smoke)
    # All evidence is saved before analysis; failed experiments are not silently retried.
    print(json.dumps({'purpose': p['purpose'], 'planned_runs': len(plan),
                      'models_frozen': MODEL_SHA, 'training_runs': 0}, ensure_ascii=False), flush=True)
    bed = Testbed()
    try:
        for i, spec in enumerate(plan):
            factory = lambda snap, clock, duration, offset=spec['order_offset']: FinalObserver(
                snap, clock, duration, model, p['window_s'], offset)
            run = bed.run(spec['scenario'], spec['mode'], spec['seed'], p['duration_s'],
                          spec['run_id'], p['stage_seconds'], spec['action_interval'], factory,
                          planned_mutation_s=spec['planned_mutation_s'], repeat_episodes=True,
                          episode_rest=p['episode_rest'], legit_interval=spec['legit_interval'])
            run.update(spec)
            run.update(code_revision='r06-final-validation', split='held_out_test',
                       planned_observation_s=p['duration_s'],
                       main_method='P1-reaction', purpose=p['purpose'])
            write(out/'runs'/(spec['run_id']+'.json'), run)
            print(f"[held-out {i+1}/{len(plan)}] {spec['run_id']} events={len(run['events'])}", flush=True)
        verify_freeze(out)
        write(out/'collection_complete.json', {'runs': len(plan), 'models_unchanged': True})
    except BaseException:
        # Keep the interrupted run's observed data, not only previously completed runs.
        with bed.world.lock:
            partial = {key: list(getattr(bed.world, key, []))
                       for key in ('events', 'mutations', 'truth', 'clients')}
        partial.update(run_id=spec['run_id'], complete=False)
        write(out/'partial_failed_run.json', partial)
        write(out/'collection_failure.json', {'traceback': traceback.format_exc(),
                                              'note': 'Incomplete; do not relabel as a complete final series.'})
        raise
    finally:
        bed.close()


def aligned_live(run, rows, repeated):
    live = run['online']
    if live['features'] != rows:
        raise ValueError('Live/replay feature mismatch: '+run['run_id'])
    for name in METHODS:
        actual = live['methods'][name]; expected = repeated[name]
        if len(actual) != len(expected):
            raise ValueError('Incomplete online trace.')
        for a, b in zip(actual, expected):
            if a['prediction'] != b['prediction'] or a['decision_online_s'] < a['end_s']:
                raise ValueError('Online decision mismatch or impossible clock.')
            for field in ('scores', 'p_obs', 'prior', 'b', 'd', 'lambda'):
                np.testing.assert_allclose(a[field], b[field], rtol=1e-10, atol=1e-12)


def analyze(root, destination):
    verify_freeze(root); p = read(root/'protocol.json'); plan = read(root/'plan.json')
    if not (root/'collection_complete.json').exists():
        raise ValueError('Collection is incomplete; failure logs must be retained.')
    expected = {x['run_id'] for x in plan}
    files = list((root/'runs').glob('*.json'))
    if {x.stem for x in files} != expected:
        raise ValueError('Missing or unexpected run files.')
    # On a subsequent verification, compare raw files against the first analysis.
    prior_manifest = root/'analysis'/'input_run_sha256.json'
    if prior_manifest.exists():
        for relative, expected_digest in read(prior_manifest).items():
            if digest(root/relative) != expected_digest:
                raise ValueError('Raw run changed since initial analysis: '+relative)
    destination.mkdir(parents=True, exist_ok=False)
    model = load_models(root/'models.json'); settings = Settings(**model['P1-reaction_settings'])
    collected = {}; records = {name: [] for name in CONDITIONS}; timing = {}
    source_counts = {}; traces = 0; coverage_counts = {}; run_integrity = {}
    for spec in plan:
        path = root/'runs'/(spec['run_id']+'.json'); r = read(path)
        run_integrity[str(path.relative_to(root))] = digest(path)
        if any(r[k] != v for k, v in spec.items()):
            raise ValueError('Run does not match its predeclared plan.')
        # Avoid ground-truth data even entering the feature-generation call.
        feed = {k: r[k] for k in ('events', 'mutations', 'end_s', 'observation_end_s')}
        source_counts[r['run_id']] = {s: sum(e['source']==s for e in r['events'])
                                      for s in ('http', 'auth', 'flow')}
        for condition, (missing, delay) in CONDITIONS.items():
            rows = windows(feed, p['window_s'], settings.horizon, missing, delay)
            output = replay_all(rows, model); y = labels(r, rows)
            if condition == 'full':
                aligned_live(r, rows, output)
                output = r['online']['methods']
                coverage_counts[r['run_id']] = np.bincount(y, minlength=6).tolist()
            item = {key: r[key] for key in ('run_id', 'profile', 'scenario', 'family', 'mode')}
            item['methods'] = {}
            for name, oo in output.items():
                met = metrics(y, oo)
                independent = from_confusion(met['confusion'])
                for key in ('accuracy', 'macro_f1', 'unknown_fraction'):
                    np.testing.assert_allclose(met[key], independent[key], atol=1e-12)
                tm = transitions(r, oo, settings.detection_horizon,
                                 'online' if condition=='full' else 'replay')
                item['methods'][name] = met
                item['methods'][name].update(transition_counts={
                    k: tm[k] for k in ('truth_transitions', 'detected', 'missed',
                                      'false_transitions', 'right_censored', 'no_window_opportunity')})
                if condition == 'full':
                    timing[(r['run_id'], name)] = tm
                key = (r['profile'], condition, name)
                acc = collected.setdefault(key, {'confusion': np.zeros((6, 7), dtype=int),
                    'brier_sum': 0.0, 'compute_ms': [], 'issue_lag': [],
                    'transitions': [], 'benign_predictions': []})
                acc['confusion'] += np.asarray(met['confusion'], dtype=int)
                acc['brier_sum'] += met['brier']*len(y)
                acc['compute_ms'].extend(o['compute_ms'] for o in oo)
                acc['transitions'].append(tm)
                if condition=='full':
                    acc['issue_lag'].extend(o['decision_online_s']-o['end_s'] for o in oo)
                if r['scenario']==0:
                    acc['benign_predictions'].extend(o['prediction'] for o in oo)
                traces += len(oo)
            records[condition].append(item)
        # Detailed transition pairing is small compared with raw event/decision journals.
        write(destination/'transitions'/(r['run_id']+'.json'),
              {m: timing[(r['run_id'], m)] for m in METHODS})
    summary = {}
    for (profile, condition, name), data in collected.items():
        m = from_confusion(data['confusion']); tr = data['transitions']
        m['brier'] = data['brier_sum']/m['windows']
        m['compute_p95_ms'] = float(np.quantile(data['compute_ms'], .95))
        m['timing'] = 'online' if condition=='full' else 'replay'
        for key in ('truth_transitions', 'detected', 'missed', 'false_transitions',
                    'right_censored', 'no_window_opportunity'):
            m[key] = sum(t[key] for t in tr)
        delays = [x['delay_s'] for t in tr for x in t['matched'] if x['delay_s'] is not None]
        m['detected_delay_median_s'] = float(np.median(delays)) if delays else None
        m['detected_delay_p95_s'] = float(np.quantile(delays, .95)) if delays else None
        m['miss_fraction'] = m['missed']/m['truth_transitions'] if m['truth_transitions'] else None
        if condition=='full':
            lag = data['issue_lag']
            m['issue_lag_p95_ms'] = float(np.quantile(lag, .95)*1000)
            m['issue_lag_max_ms'] = float(max(lag)*1000)
        benign = data['benign_predictions']
        m['S0'] = {'windows': len(benign), 'active_labels': sum(x>0 for x in benign),
                   'unknown': sum(x<0 for x in benign),
                   'active_fraction': sum(x>0 for x in benign)/len(benign) if benign else None}
        summary.setdefault(profile, {}).setdefault(condition, {})[name] = m
    comparisons = {}
    for profile in (x['name'] for x in p['profiles']):
        group = [r for r in records['full'] if r['profile']==profile]
        comparisons[profile] = {}
        for control in METHODS[1:]:
            ci = paired_interval(group, METHODS[0], control, p['bootstrap_replicates'])
            ci['role'] = 'primary' if profile=='nominal' and control=='P0-matched' else 'secondary'
            ci['precision_target_met'] = (ci.get('half_width') <= p['target_half_width']) if 'half_width' in ci else None
            # Compare measured latencies only on the SAME detected directed references.
            differences = []
            for rec in group:
                a = timing[(rec['run_id'], METHODS[0])]['matched']
                b = timing[(rec['run_id'], control)]['matched']
                if len(a)!=len(b):
                    raise ValueError('Reference transition counts differ between methods.')
                differences.extend(v['delay_s']-u['delay_s'] for u, v in zip(a, b)
                                   if u['delay_s'] is not None and v['delay_s'] is not None)
            ci['common_detected_count'] = len(differences)
            ci['median_paired_delay_control_minus_main_s'] = float(np.median(differences)) if differences else None
            comparisons[profile][control] = ci
    report = {'purpose': p['purpose'], 'lab_id': 'lab02', 'article_id': 'article2',
              'model_sha256': MODEL_SHA, 'run_count': len(plan), 'retraining': False,
              'online_replay_verified': True, 'checked_decision_rows': traces,
              'source_counts': source_counts, 'class_windows_by_run': coverage_counts,
              'metrics': summary, 'comparisons': comparisons,
              'limitations': ['One generator, one process, common clock; HTTP 409 and provisioned sessions.',
                              'Models trained earlier; this evaluates the frozen fitted instance, not retraining variability.',
                              'Four live variants share a process and feature computation; timing includes contention.',
                              'Secondary masked/delayed views are replay, not extra network trials.',
                              'No target accuracy, guaranteed superiority, SLA or closed-loop defense claim.']}
    write(destination/'summary.json', report); write(destination/'per_run.json', records)
    write(destination/'input_run_sha256.json', run_integrity)
    write(destination/'verification.json', {'model_sha256': MODEL_SHA,
          'run_count': len(plan), 'checked_decision_rows': traces,
          'online_features_and_decisions_match_replay': True,
          'classification_metrics_checked_from_confusion_matrices': True})
    write(destination/'sha256.json', {str(f.relative_to(destination)): digest(f)
                                     for f in destination.rglob('*') if f.is_file()})
    print(json.dumps({'purpose': p['purpose'], 'run_count': len(plan),
                      'output': str(destination), 'online_replay_verified': True,
                      'comparisons': comparisons}, ensure_ascii=False, indent=2), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('run'); run.add_argument('--output', required=True)
    run.add_argument('--models'); run.add_argument('--smoke', action='store_true')
    audit = sub.add_parser('verify'); audit.add_argument('folder'); audit.add_argument('--output', required=True)
    sub.add_parser('plan')
    args = parser.parse_args()
    if args.command=='plan':
        p = protocol(); print(json.dumps({'protocol': p, 'runs': len(make_plan(p))}, ensure_ascii=False, indent=2))
    elif args.command=='run':
        root = Path(args.output).resolve()
        acquire(root, find_model(args.models), args.smoke)
        analyze(root, root/'analysis')
    else:
        root = Path(args.folder).resolve(); output = Path(args.output).resolve()
        if output==root or root in output.parents:
            raise ValueError('Verification output must be outside the original evidence directory.')
        analyze(root, output)


if __name__=='__main__':
    main()
