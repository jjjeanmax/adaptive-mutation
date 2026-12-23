"""Passive comparison of 1bcf7bd and e6990f2. Only local Git objects and memory.

Run with Python 3.12 -I -S -B. Require the exact reviewed v32 helper, both
scorers, the declarations, all eight sets of input logs, and saved reports.
The network/server implementation is never imported. No information is sent.
"""
import ast
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
from types import ModuleType

OLD = '1bcf7bd709c901c447345a760d23d3359eeee325'
NEW = 'e6990f2b775cc8463b4349a0dabbd1973ac1c02d'
SCORERS = {OLD:'fc96325f1c038dec1cf829ed98c805ba0f9bd713b4401e9cb475e97f7c041a8d',
           NEW:'9ddc58931766e892dd5e1b294eb3647785399b7b9d280704c8b8a324bb0987f2'}
REPORTS = {OLD:'cbe43ba2bfe17500d7eef96bf7cf5ad6c1856f6972e82f3bd8dbe5ad2c8b69c2',
           NEW:'6711b6474b0c8a02b2415a4033ad776ee5125a7d47acac4df2fc7772502fa30a'}
HELPER = 'c0ac7ee8297622e5c8bbf62041eb23da41f9b9b612084e9a18bd54383e5da989'


def require(valid, label):
    if not valid:
        raise ValueError(label)


def helper():
    path = Path(__file__).with_name('verify_claude_v32.py')
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    require(sha256(raw).hexdigest()==HELPER, 'v32 helper')
    module = ModuleType('v32')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), vars(module))
    return module


def scorer(v32, files, rev):
    common = files['stand_common_v3.py']
    code = files['evaluate_v3.py']
    require(sha256(common).hexdigest()==v32.COMMON, 'common declarations')
    require(sha256(code).hexdigest()==SCORERS[rev], 'scoring code')
    # Only the literal declarations used by the reviewed evaluator.
    constants = ModuleType('stand_common_v3')
    for item in ast.parse(common).body:
        if isinstance(item, ast.Assign) and isinstance(item.targets[0], ast.Name):
            name = item.targets[0].id
            if name in ('MODE_PURPOSE', 'LOOPBACK_LABEL', 'PERIOD_MS', 'PLANNED_SLOTS', 'NORM_MS',
                        'GAP_MS', 'FORMAT', 'DEADLINE_MS', 'MODES', 'PLACEMENT_ROLES'):
                setattr(constants, name, ast.literal_eval(item.value))
    previous = sys.modules.get(constants.__name__)
    paths = sys.path[:]
    try:
        sys.modules[constants.__name__] = constants
        m = ModuleType('offline_v35')
        m.__file__ = str(v32.ROOT/v32.PREFIX/'evaluate_v3.py')
        exec(compile(code, m.__file__, 'exec'), vars(m))
        return m.evaluate_journals
    finally:
        sys.path[:] = paths
        if previous is None:
            del sys.modules[constants.__name__]
        else:
            sys.modules[constants.__name__] = previous


def shifted(wire, fault):
    """Only alter copies. Keep clock readings at their original sequence numbers."""
    logs = deepcopy(wire)
    coord = logs['coordinator.jsonl']
    if fault == 'late_registration':
        # A registration during the run does not imply it preceded this block.
        index, = [i for i,r in enumerate(coord) if r.get('node_role')=='service']
        times = [{k:r[k] for k in ('seq','perf_ns','mono_ns','wall_utc_ns')} for r in coord]
        coord.insert(-1, coord.pop(index))
        for row, stamp in zip(coord, times):
            row.update(stamp)
        require([r['event'] for r in coord[-3:]]==['block_end','role_hello','run_end'], 'late service')
        return logs
    if fault == 'late_ready':
        i, = [j for j,r in enumerate(coord) if r['event']=='meter_ready']
        require(coord[i+1]['event']=='open_sent', 'W1 opening')
        stamps = ('seq','perf_ns','mono_ns','wall_utc_ns')
        a, b = coord[i:i+2]
        coord[i:i+2] = [dict(src, **{key:clock[key] for key in stamps}) for src,clock in ((b,a),(a,b))]
        return logs
    if fault == 'foreign_copy':
        service, = [rows for k,rows in logs.items() if k.startswith('service-')]
        clock = 'service-abcdef012345'
        logs[clock+'.jsonl'] = [dict(r,clock_id=clock) for r in service]
        return logs
    recipient, = [rows for k,rows in logs.items() if k.startswith('recipient-')]
    clock = 'recipient-0123456789ab'
    current = recipient[0]['clock_id']
    logs[clock+'.jsonl'] = [dict(recipient[0], clock_id=clock, previous_clock_id=current),
                            dict(recipient[-1],clock_id=clock,seq=2)]
    alive, = [r for r in coord if r['event']=='recipient_alive']
    require(alive['recipient_clock_id']==current, 'recipient identity')
    if fault == 'no_reply':
        coord.remove(alive)
    elif fault == 'delayed_hello':
        hello, = [r for r in coord if r['event']=='role_hello' and r['node_clock_id']==current]
        # Repeat the earlier greeting with the later receipt timestamp.
        # No new task-specific request/response exists in this copy.
        late = dict(hello, **{k:alive[k] for k in ('seq','perf_ns','mono_ns','wall_utc_ns')})
        coord[coord.index(alive)] = late
    else:
        raise ValueError(fault)
    for i,r in enumerate(coord,1):
        r['seq'] = i
    return logs


def originals(v32, rev, files, evaluate):
    digest, reports = sha256(), sha256()
    for name in sorted(files):
        if name.endswith('evaluation.json'):
            reports.update(name.encode()+b'\0'+files[name])
    require(reports.hexdigest()==REPORTS[rev], 'archived reports')
    cases = {}
    for case in v32.CASES:
        prefix = 'controls_run_v3/'+case+'/journals/'
        logs = {}
        for file in sorted(files):
            if file.startswith(prefix) and file.endswith('.jsonl'):
                name = file[len(prefix):]
                digest.update((case+'/'+name+'\0').encode()+files[file])
                logs[name] = [json.loads(r) for r in files[file].splitlines() if r.strip()]
        cases[case] = logs
    require(digest.hexdigest()==v32.INPUTS, 'archived journals')
    total, accepted = 0, 0
    for case, logs in cases.items():
        result = evaluate(deepcopy(logs))
        expected = json.loads(files['controls_run_v3/'+case+'/evaluation.json'])
        require(all(v==expected[k] for k,v in result.items()), 'replay '+case)
        ok = result['integrity']['accepted']
        require(ok==(case in v32.SIZES), 'unexpected integrity '+case)
        if ok:
            accepted += 1
            count = v32.SIZES[case]
            require(v32.confirmed(logs)==(count,count), 'independent count '+case)
            require(result['service_confirmation']['ok_requests_confirmed_once']==count, case)
            require(all(p['overlap']['ready_before_opens'] for p in result['pairs']), 'late readiness')
            total += count
        print(rev[:7], case, 'accepted' if ok else 'rejected', len(result['pairs']), 'pairs')
    require((len(cases),accepted,total)==(8,3,715), 'archive totals')
    print(rev[:7], '8/8 archive comparisons, 3 accepted and 5 rejected, 715/715 confirmed requests')
    return cases['wire56-3300']


def compare(v32, rev):
    files = v32.snapshot(rev, None)
    evaluate = scorer(v32, files, rev)
    wire = originals(v32, rev, files, evaluate)
    for fault in ('original','lost','missing','repeated','no_hello','moved_one','moved_all',
                  'foreign_copy','late_ready','late_registration','no_reply','delayed_hello'):
        if fault == 'original':
            logs = deepcopy(wire)
        elif fault in ('foreign_copy','late_ready','late_registration','no_reply','delayed_hello'):
            logs = shifted(wire, fault)
        else:
            logs = v32.change(wire, fault)
        confirmed, needed = v32.confirmed(logs)
        expected = {'no_hello':0,'moved_one':67,'moved_all':0,'missing':67,'repeated':67,'lost':0}
        require(needed==68 and confirmed==expected.get(fault,68), 'independent count '+fault)
        result = evaluate(logs)
        pair, = result['pairs']
        source_missing = fault in ('no_hello','moved_one','moved_all')
        rejected = (fault in ('lost','missing','repeated') or (rev==NEW and source_missing)
                    or (rev==OLD and fault=='foreign_copy'))
        unknown = rejected or fault in ('late_ready','no_reply')
        require(result['integrity']['accepted']==(not rejected), 'integrity '+fault)
        require(pair['pair_outcome']==('unknown' if unknown else 'success'), 'pair '+fault)
        require(pair['success_unverified']==rejected, 'unverified '+fault)
        summary = result['service_confirmation']
        if rev==NEW:
            require(summary['ok_requests_confirmed_once']==confirmed, 'registered '+fault)
            foreign = {'no_hello':68,'moved_one':1,'moved_all':68,'foreign_copy':68}.get(fault,0)
            require(summary['answers_in_unregistered_journals']==foreign, 'foreign '+fault)
            only = summary['ok_requests_answered_only_in_unregistered_journals']
            require(len(only)==(foreign if source_missing else 0), 'foreign only '+fault)
            kinds = {r['kind'] for r in result['integrity']['failures']}
            if rejected:
                kind = {'no_hello':'service_unregistered','lost':'service_journal_missing'}.get(fault,'service_answer')
                require(kinds=={kind}, 'failure kind '+fault)
        elif source_missing:
            require(summary['ok_requests_confirmed_once']==68, 'historical credit')
        require(pair['overlap']['ready_before_opens']==(fault!='late_ready'), 'ready '+fault)
        require(pair['overlap']['state']==('gap' if fault=='late_ready' else 'confirmed'), 'overlap '+fault)
        if fault in ('no_reply','delayed_hello'):
            # Diagnostic of an open limitation, not evidence that a late greeting
            # establishes liveness. Both variants lack a new bound reply.
            require(len(result['tasks'])==2 and all(r['break_localised']==(fault=='delayed_hello')
                                                     for r in result['tasks']), 'break '+fault)
        print(rev[:7], fault, pair['pair_outcome'], 'unverified', pair['success_unverified'],
              'scorer', summary['ok_requests_confirmed_once'], 'registered', confirmed, '/', needed,
              'overlap', pair['overlap']['state'], 'localised', [r['break_localised'] for r in result['tasks']])


if __name__ == '__main__':
    require(len(sys.argv)==1, 'this check takes no paths or network inputs')
    v32 = helper()
    for revision in (OLD, NEW):
        compare(v32, revision)
