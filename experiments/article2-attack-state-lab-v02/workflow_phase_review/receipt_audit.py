"""Reproduce the admission-integrity diagnostic and compare frozen methods on receipt faults."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path

from workflow_queue_admission.method import Session as Rule
from workflow_queue_admission_fit.fit import TICKS
from workflow_queue_admission_fit.model import Session as Learned
from workflow_queue_admission_fit.stream import HERE as MODEL_DIR, load_model
from workflow_queue_lineage.method import CODES
from .relation import Observation
from .receipts import VERSION


HERE = Path(__file__).resolve().parent


def fixture(kind, code, frozen):
    """Same continuing post-gap job, remaining depths 2,1,1...; all times are local fixtures."""
    sid, epoch, token = 'fixture-sid', 'fixture-epoch', 'job'
    rule, learned = Rule(sid, epoch), Learned(sid, epoch, frozen)
    checked = Observation(sid, epoch)
    history = []
    initial = 2 if kind == 'replace_other_with_target' else 3
    for i, t in enumerate(TICKS[:5]):
        initial_now = initial
        if i in (1, 2):
            if kind == 'replace_other_with_target':
                initial_now = 3
            elif kind == 'replace_target_with_other':
                initial_now = 2
        proof = [sid, epoch, code, token, initial_now, 1, 1]
        if i in (1, 2) and kind == 'missing_then_return':
            proof = None
        if i in (1, 2) and kind == 'changed_stamp':
            proof[5] = 2
        # A separate background request makes the next revision plausible even
        # when this continuing job's depth did not change.
        background = 'other-' + str(i)
        other = 'B' if code == 'A' else 'A'
        src, ingress, rev = t-2, t-1, i+10
        items = [[code, token, 1 if i else 2, proof],
                 [other, background, 1, [sid, epoch, other, background, 1, src, rev]]]
        for observer in (rule, learned, checked):
            if observer.receive(sid, epoch, rev, src, ingress, items) != 'queued':
                raise ValueError('fixture snapshot rejected')
        plain, fit = rule.decide(t), learned.decide(t)
        work = checked.snapshot_status(t)
        history.append({'rule': plain['point'][code], 'learned': fit['point'][code],
                        'integrity': checked.receipt_state[token], 'work': work[code]})
    return history


def measure():
    frozen = load_model(MODEL_DIR)
    measured = MODEL_DIR / 'measured'
    pins = dict(frozen['development_input_sha256'],
                TEST=json.loads((measured/'result.json').read_bytes())['test_input_sha256'])
    results = {}
    seen = set()
    for split in ('TRAIN', 'CALIBRATION', 'POLICY', 'TEST'):
        files = sorted((measured/split).glob('g*.json.gz'))
        if len(files) != 12 or set(pins[split]) != {path.name for path in files}:
            raise ValueError('incomplete archive roster')
        counts = {c: Counter() for c in CODES}
        snapshots, fresh, comparisons = 0, 0, Counter()
        for path in files:
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != pins[split][path.name]:
                raise ValueError(f'archive changed: {path.name}')
            group = json.loads(gzip.decompress(raw))
            if group['split'] != split or len(group['sid']) != 2:
                raise ValueError('wrong split or enrolled session count')
            for actor,(sid,epoch) in enumerate(zip(group['sid'], group['epoch'], strict=True)):
                if sid in seen:
                    raise ValueError('reused SID')
                seen.add(sid)
                obs = Observation(sid, epoch)
                learned = Learned(sid, epoch, frozen)
                reads = [r for r in group['reads'] if r[1] == actor]
                outputs = {(r[2],r[3]): r[5:7] for r in group['events'] if r[1] == actor}
                pos = 0
                for t in TICKS:
                    while pos < len(reads) and reads[pos][4] < t:
                        _,_,rev,src,ingress,_,items = reads[pos]
                        obs.receive(sid, epoch, rev, src, ingress, items)
                        learned.receive(sid, epoch, rev, src, ingress, items)
                        pos += 1
                    snapshots += 1
                    obs.snapshot_status(t)
                    fresh += obs.last_source is not None
                    for c, qualities in obs.receipt_diagnostics()['by_code'].items():
                        counts[c].update(qualities)
                    fit_point = learned.decide(t)['point']
                    # The historic collection recorded the rule for all four cohorts
                    # and the learned model only for the held-out TEST.
                    received_rule = outputs['q4',t]
                    comparisons['frozen_binary_disagreements'] += sum(
                        fit_point[c] != v for c,v in zip(CODES,received_rule,strict=True))
                    if split == 'TEST':
                        if [fit_point[c] for c in CODES] != outputs['fit',t]:
                            raise ValueError('learned points differ from original receiver')
                        comparisons['learned_test_points_reproduced'] += len(CODES)
        results[split] = {'paired_ticks': snapshots, 'fresh_paired_ticks': fresh,
                          'request_instances_at_scheduled_ticks': counts, 'comparison': comparisons}
    cases = ['missing_then_return', 'replace_other_with_target', 'replace_target_with_other', 'changed_stamp']
    return {'version': VERSION, 'unique_archive_sessions': len(seen), 'original_archive': results,
            'controlled_software_fixtures': {c:{k:fixture(k,c,frozen) for k in cases} for c in CODES}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    result = measure()
    path = HERE / 'receipt_result.json'
    if args.save:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,allow_nan=False)
            f.write('\n')
    elif result != json.loads(path.read_bytes()):
        raise SystemExit('admission-integrity result differs from the stored report')
    print(json.dumps({k:v for k,v in result.items() if k != 'controlled_software_fixtures'}))
