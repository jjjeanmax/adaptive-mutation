"""Replay Claude's pinned third revision. Use the stand directory from 36aa29f."""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys


def check(ok):
    if not ok:
        raise ValueError('Mismatch in 36aa29f replay')


def verify(root):
    for name, digest in {
        'evaluate_v3.py': 'f5e895949272b631107e12c973fd788110bf177b47d104237e40eeb4771720cb',
        'stand_common_v3.py': '6c3e0bb1d19a5d8f33f4ed53ebd0ac9dacd6344c0e368a133f45333761e5dd1c',
    }.items():
        check(sha256((root / name).read_bytes().replace(b'\r\n', b'\n')).hexdigest() == digest)
    sys.path.insert(0, str(root))
    import evaluate_v3 as evaluator

    stored = {}
    for case in ('controls-3500', 'wire56-3300', 'tamper/a', 'tamper/b'):
        folder = root / 'controls_run_v3' / case
        logs, _ = evaluator.load_dir(folder)
        saved = json.loads((folder / 'evaluation.json').read_bytes())
        out = evaluator.evaluate_journals(logs)
        check(all(saved[k] == v for k, v in out.items()))
        check(out['integrity']['accepted'] == (not case.startswith('tamper')))
        print(case, [item['pair_outcome'] for item in out['pairs']])
        if case.startswith('tamper'):
            continue
        stored[case] = logs
        requests = [r for k in logs if k.startswith('meter-') for r in logs[k] if 'request_id' in r]
        replies = [r for k in logs if k.startswith('service-') for r in logs[k] if r['event'] == 'answer']
        ids = Counter(r['request_id'] for r in requests)
        check(len(ids) == len(requests) == {'controls-3500': 503, 'wire56-3300': 68}[case])
        check(ids == Counter(r['request_id'] for r in replies))
        check(all(r['status'] == 'ok' and r['sent_perf_ns'] <= r['answered_perf_ns'] <= r['perf_ns']
                  and r['latency_ns'] == r['answered_perf_ns'] - r['sent_perf_ns'] for r in requests))
        check(all(item['overlap']['ready_before_opens'] for item in out['pairs']))
        print(len(ids), 'confirmed requests,', len(out['pairs']), 'blocks ready before opens')

    for control in ('answer_after_write', 'negative_wall_time', 'no_service_log'):
        logs = deepcopy(stored['wire56-3300'])
        row, = [r for k in logs if k.startswith('meter-') for r in logs[k] if r['seq'] == 49]
        check(row['req_seq'] == 24 and row['planned'])
        if control == 'answer_after_write':
            row['answered_perf_ns'] = row['perf_ns'] + 1
            row['latency_ns'] = row['answered_perf_ns'] - row['sent_perf_ns']
        elif control == 'negative_wall_time':
            row['wall_utc_ns'] = -1
        else:
            logs.pop(next(k for k in logs if k.startswith('service-')))
        out = evaluator.evaluate_journals(logs)
        verdict = out['integrity']['accepted'], out['pairs'][0]['pair_outcome']
        print('Recorded behavior on modified copy:', control, verdict)
        # Regression witness, not a requirement for subsequent versions.
        check(verdict == (True, 'success'))


if __name__ == '__main__':
    verify(Path(sys.argv[1]).resolve(strict=True))
