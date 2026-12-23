"""Offline replay of two pinned stand snapshots. No traffic or load generators.

Run with Python 3.12, -I -S -B. Without arguments, use locally available Git
objects only. Alternatively pass the extracted common/stand folder for 1bcf7bd
and optionally the earlier folder for 04d5bfe. All changes are in memory.
"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
PREFIX = 'analyses/claude_validation/common/stand/'
OLD = '04d5bfead106873e39170fe3ef49e53e5691b90e'
NEW = '1bcf7bd709c901c447345a760d23d3359eeee325'
EVALUATOR = {OLD: '1005da8e8583e76436f41b0ca4b0ec73bce0f5ce40184895113643cf4e10359b',
             NEW: 'fc96325f1c038dec1cf829ed98c805ba0f9bd713b4401e9cb475e97f7c041a8d'}
COMMON = '278c918a3d8c387ccbdb6fca2832fdae7f55ee86732a3f57a2f31b9288771596'
INPUTS = '05631ab3702676045c867e69d006ae99a02bb4a1d5c9a75f1903fe7ab227ab53'
SIZES = {'controls-3500': 503, 'wire56-3300': 68, 'sends-3500': 144}
CASES = (*SIZES, 'tamper/a', 'tamper/b', 'tamper/c1', 'tamper/c2', 'tamper/d')


def require(ok, label):
    if not ok:
        raise ValueError(label)


def snapshot(revision, folder):
    targets = ('stand_common_v3.py', 'evaluate_v3.py', 'controls_run_v3')
    if folder:
        root = Path(folder).resolve(strict=True)
        return {p.relative_to(root).as_posix(): p.read_bytes().replace(b'\r\n', b'\n')
                for name in targets for p in ([root/name] if name.endswith('.py')
                                               else (root/name).rglob('*')) if p.is_file()}
    raw = subprocess.check_output(['git', '--no-lazy-fetch', 'archive', '--format=tar', revision, '--',
                                   *(PREFIX+n for n in targets)], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        return {m.name[len(PREFIX):]: archive.extractfile(m).read().replace(b'\r\n', b'\n')
                for m in archive if m.isfile() and m.name.startswith(PREFIX)}


def evaluator(files, revision):
    # Execute only the two reviewed modules, from the exact bytes checked.
    for name, pin in [('stand_common_v3.py', COMMON), ('evaluate_v3.py', EVALUATOR[revision])]:
        require(sha256(files[name]).hexdigest() == pin, 'changed '+name)
    path = sys.path[:]
    previous = sys.modules.get('stand_common_v3')
    try:
        for name in ('stand_common_v3', 'evaluate_v3'):
            module = ModuleType(name)
            module.__file__ = str(ROOT / PREFIX / (name+'.py'))
            exec(compile(files[name+'.py'], module.__file__, 'exec'), module.__dict__)
            if name == 'stand_common_v3':
                sys.modules[name] = module
        return module
    finally:
        sys.path[:] = path
        if previous is None:
            sys.modules.pop('stand_common_v3', None)
        else:
            sys.modules['stand_common_v3'] = previous


def confirmed(logs):
    # Only services greeted by this coordinator can confirm these requests.
    declared = {r['node_clock_id'] for r in logs['coordinator.jsonl']
                if r['event']=='role_hello' and r['node_role']=='service'}
    needed = Counter(r['request_id'] for log in logs.values() for r in log
                     if r['role']=='meter' and r['event'] in ('request','request_outside_window')
                     and r['status']=='ok')
    answers = Counter(r['request_id'] for log in logs.values() for r in log
                      if r['role']=='service' and r['event']=='answer' and r['clock_id'] in declared)
    return sum(count == answers[k] == 1 for k, count in needed.items()), sum(needed.values())


def change(original, fault):
    logs = deepcopy(original)
    service, = [v for k,v in logs.items() if k.startswith('service-')]
    meter, = [v for k,v in logs.items() if k.startswith('meter-')]
    row, = [r for r in meter if r['seq']==49]
    require(row['planned'] and row['req_seq']==24 and row['planned_order']==4, 'W1 slot')
    number, = [i for i,r in enumerate(service) if r.get('request_id') == row['request_id']]
    if fault == 'backward':
        row['answered_perf_ns'] = row['perf_ns'] + 1
        row['latency_ns'] = row['answered_perf_ns'] - row['sent_perf_ns']
    elif fault == 'negative':
        row['wall_utc_ns'] = -1
    elif fault == 'lost':
        del logs[next(k for k in logs if k.startswith('service-'))]
    elif fault == 'missing':
        service.pop(number)
    elif fault == 'repeated':
        service.insert(number, deepcopy(service[number]))
    elif fault == 'no_hello':
        coord = logs['coordinator.jsonl']
        coord[:] = [r for r in coord if not (r['event']=='role_hello' and r['node_role']=='service')]
    elif fault in ('moved_one','moved_all'):
        # Keep the declared service's journal, but transfer answers to a
        # service with a different clock_id not met by this coordinator.
        extra = 'service-abcdef012345'
        if fault == 'moved_one':
            moved = [service.pop(number)]
        else:
            moved = service[1:-1]
            del service[1:-1]
        logs[extra+'.jsonl'] = [dict(r, clock_id=extra) for r in [service[0],*moved,service[-1]]]
    else:
        raise ValueError(fault)
    for records in logs.values():
        for i,r in enumerate(records, 1):
            r['seq'] = i
    return logs


def review(revision, folder=None):
    files = snapshot(revision, folder)
    ev = evaluator(files, revision)
    digest = sha256()
    for case in CASES:
        prefix = 'controls_run_v3/'+case+'/'
        logs = {}
        for file in sorted(files):
            if file.startswith(prefix+'journals/') and file.endswith('.jsonl'):
                name = file.rsplit('/',1)[1]
                digest.update((case+'/'+name+'\0').encode()+files[file])
                logs[name] = [json.loads(line) for line in files[file].splitlines() if line.strip()]
        expected = json.loads(files[prefix+'evaluation.json'])
        result = ev.evaluate_journals(deepcopy(logs))
        require(all(v == expected[k] for k,v in result.items()), 'stored fields '+case)
        require(result['integrity']['accepted'] == (case in SIZES), case)
        if case in SIZES:
            require(confirmed(logs) == (SIZES[case],)*2, 'independent recount '+case)
            require(all(p['overlap']['ready_before_opens'] for p in result['pairs']), 'late meter')
            print(revision[:7], case, confirmed(logs), len(result['pairs']))
        if case == 'wire56-3300':
            original = logs
    require(digest.hexdigest() == INPUTS, 'changed journals')
    for fault in ('negative','backward','lost','missing','repeated','no_hello','moved_one','moved_all'):
        logs = change(original, fault)
        count = confirmed(logs)
        result = ev.evaluate_journals(logs)
        pair, = result['pairs']
        accepted = result['integrity']['accepted']
        residual = fault in ('no_hello','moved_one','moved_all')
        success = residual or (revision==OLD and fault in ('lost','repeated'))
        require(accepted == success and pair['pair_outcome'] == ('success' if success else 'unknown'), fault)
        if revision == NEW:
            require(pair['success_unverified'] == (fault in ('lost','missing','repeated')), fault)
            kinds = {x['kind'] for x in result['integrity']['failures']}
            if fault == 'lost':
                require(kinds == {'service_journal_missing'}, fault)
            if fault in ('missing','repeated'):
                require(kinds == {'service_answer'}, fault)
            reported = result['service_confirmation']['ok_requests_confirmed_once']
            require(reported == (0 if fault=='lost' else 68 if residual else 67), fault)
        if residual:
            require(count == (67 if fault=='moved_one' else 0,68), fault)
        print(revision[:7], fault, pair['pair_outcome'], pair.get('success_unverified'),
              'reported', reported if revision == NEW else '-', 'declared service', count)


if __name__ == '__main__':
    require(len(sys.argv) <= 3, 'expected [new_stand [old_stand]]')
    if len(sys.argv) != 2:
        review(OLD, sys.argv[2] if len(sys.argv)==3 else None)
    review(NEW, sys.argv[1] if len(sys.argv)>1 else None)
