"""Passive local check of the stand 3.2 journal scorer. Python -I -S -B.

Never imports any server, coordinator or client. Replays historical logs
and changes private in-memory copies only. No claims of field validation.
"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import tarfile
from types import ModuleType, SimpleNamespace

OLD = 'e6990f2b775cc8463b4349a0dabbd1973ac1c02d'
NEW = '580ce30b44f04d27fcce7beac0699fcb1ad72578'
HELPER = 'ba5c79cb8ad335ae68e71d43c4adc7828f5642ecbc53bf5ec5c2750c17540afc'
COMMON = 'bdce761ac546cd0a246d8c9a4235cd463ee8697a9b66c12153a4cacb3c431e67'
SCORER = 'c579fce2c6cf9c85761e22c9608baf64eb5691b464c5480b029cd0f37b86c7b4'
REPORTS = 'c8767a3a7b0cc8235f8b507ddcfff1ef48d0e6e1b078aa9610019fc0dada8312'
FRESH = 'e8d9f8e7f1b24bb0867776757412ec88308fad4f5cd8b8a3951ee779b2cce136'


def require(valid, label):
    if not valid:
        raise ValueError(label)


def helpers():
    path = Path(__file__).with_name('verify_claude_v35.py')
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    require(sha256(raw).hexdigest()==HELPER, 'v35 helper')
    v = ModuleType('v35')
    v.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), vars(v))
    v.SCORERS[NEW] = SCORER
    v.REPORTS[NEW] = REPORTS
    return v, v.helper()


def fresh(v32):
    prefix = v32.PREFIX+'controls_run_v32/controls-3500/'
    raw = subprocess.check_output(['git','--no-lazy-fetch','archive','--format=tar',NEW,'--',prefix],
                                  cwd=v32.ROOT)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        files = {m.name[len(prefix):]:archive.extractfile(m).read().replace(b'\r\n',b'\n')
                 for m in archive if m.isfile() and m.name.startswith(prefix)}
    digest = sha256()
    for name in sorted(files):
        digest.update(name.encode()+b'\0'+files[name])
    require(digest.hexdigest()==FRESH, 'new controls and report')
    logs = {k.split('/')[-1]:[json.loads(r) for r in raw.splitlines()] for k,raw in files.items()
            if k.startswith('journals/') and k.endswith('.jsonl')}
    return logs, json.loads(files['evaluation.json'])


def before_block(logs, pair):
    """Count only replies from clocks registered before this block began.

    Do not compare timestamps across machines. The coordinator's own
    journal gives the ordering, the request ID links the other records.
    """
    coord = logs['coordinator.jsonl']
    block = pair['block']
    start, = [r['seq'] for r in coord if r['event']=='block_start' and r['block']==block]
    clocks = {r['node_clock_id'] for r in coord if r['event']=='role_hello'
              and r['node_role']=='service' and r['seq']<start}
    needed = Counter(r['request_id'] for rows in logs.values() for r in rows if r['role']=='meter'
                     and r['event'] in ('request','request_outside_window') and r['block']==block
                     and r['status']=='ok')
    answers = Counter(r['request_id'] for rows in logs.values() for r in rows
                      if r['role']=='service' and r['event']=='answer' and r['clock_id'] in clocks)
    return sum(count==answers[key]==1 for key,count in needed.items()), sum(needed.values())


def wire_checks(v, v32, rev, files, evaluate):
    wire = v.originals(v32, rev, files, evaluate)
    for fault in ('original','no_reply','delayed_hello','late_registration','late_ready','foreign_copy',
                  'no_hello','moved_one','moved_all'):
        if fault in ('no_hello','moved_one','moved_all'):
            data = v32.change(wire, fault)
        else:
            data = deepcopy(wire) if fault=='original' else v.shifted(wire, fault)
        result = evaluate(data)
        pair, = result['pairs']
        source_missing = fault in ('no_hello','moved_one','moved_all')
        success = (fault in ('original','late_registration','foreign_copy')
                   or (rev==OLD and fault=='delayed_hello'))
        require(pair['pair_outcome']==('success' if success else 'unknown'), fault)
        require(pair['success_unverified']==source_missing, 'unverified '+fault)
        total = result['service_confirmation']['ok_requests_confirmed_once']
        require((total,68)==v32.confirmed(data), 'archive count '+fault)
        early = before_block(data, pair)
        require(early==(0 if fault=='late_registration' else total,68), 'early count '+fault)
        count = sum(r['break_localised'] is True for r in result['tasks'])
        require(count==(2 if fault=='delayed_hello' and rev==OLD else 0), 'localisation '+fault)
        print(rev[:7], 'W1', fault, pair['pair_outcome'], 'localised', count, 'archive', total,
              'registered before block', early)


def test_case(logs, scenario):
    data = deepcopy(logs)
    coord = data['coordinator.jsonl']
    if scenario in ('late_registration','after_C3'):
        i, = [j for j,r in enumerate(coord) if r.get('node_role')=='service']
        stamps = [{k:r[k] for k in ('seq','perf_ns','mono_ns','wall_utc_ns')} for r in coord]
        hello = coord.pop(i)
        position = [j for j,r in enumerate(coord) if r['event']=='block_end']
        coord.insert(position[-1 if scenario=='late_registration' else 2]+1,hello)
        for stamp,r in zip(stamps,coord):
            r.update(stamp)
        return data
    if scenario == 'missing_late_service':
        add = next(r for r in coord if r.get('node_role')=='service')
        last = next(r for r in reversed(coord) if r['event']=='block_end')
        replica = dict(add, node_clock_id='service-abcdef012345',
                       **{k:last[k] for k in ('perf_ns','mono_ns','wall_utc_ns')})
        coord.insert(-1,replica)
    else:
        # Removing the second planned-restart notice leaves an unexplained
        # change of clock after C3-C6. None of their task records change.
        planned = [r for r in coord if r['event']=='restart_planned']
        coord.remove(planned[-1])
        replies = [r for r in coord if r['event']=='alive_reply']
        old, target = replies[2:4] if scenario=='old_reply' else replies[1:3]
        if scenario=='no_reply':
            coord.remove(target)
        elif scenario=='delayed_hello':
            hello = next(r for r in coord if r.get('node_clock_id')==target['recipient_clock_id'])
            coord[coord.index(target)] = dict(hello, **{k:target[k] for k in ('perf_ns','mono_ns','wall_utc_ns')})
        elif scenario=='old_reply':
            target.update(probe_id=old['probe_id'], alive_seq=old['alive_seq'])
        elif scenario!='valid_probe':
            raise ValueError(scenario)
    for i,r in enumerate(coord,1):
        r['seq'] = i
    return data

def current_checks(v32, evaluate):
    original, expected = fresh(v32)
    baseline = evaluate(deepcopy(original))
    require(all(v==expected[k] for k,v in baseline.items()), '3.2 saved report')
    require(baseline['placement']['deployment']=='local-loopback', 'control type')
    require(baseline['journal_format']=='stand-v3.2' and v32.confirmed(original)==(503,503), '3.2 logs')
    print(NEW[:7], '3.2 control report reproduced, 503/503 confirmed')
    for scenario in ('valid_probe','no_reply','delayed_hello','old_reply','late_registration',
                     'after_C3','missing_late_service'):
        data = test_case(original,scenario)
        result = evaluate(data)
        block = 'C4' if scenario=='old_reply' else 'C3'
        pairs = result['pairs']
        pair, = [p for p in pairs if p['control']==block]
        tasks = [r for r in result['tasks'] if r['control']==block]
        localised = sum(r['break_localised'] is True for r in tasks)
        require(len(tasks)==2 and localised==(2 if scenario=='valid_probe' else 0), 'break '+scenario)
        success = scenario in ('valid_probe','late_registration','after_C3')
        require(pair['pair_outcome']==('success' if success else 'unknown'), 'pair '+scenario)
        kinds = {r['kind'] for r in result['integrity']['failures']}
        expected_kind = {'old_reply':'liveness','missing_late_service':'service_journal_missing'}.get(scenario)
        require(kinds==({expected_kind} if expected_kind else set()), 'integrity '+scenario)
        early = [before_block(data,p) for p in pairs]
        archive = result['service_confirmation']['ok_requests_confirmed_once']
        require(archive==503 and len(early)==7 and sum(n for _,n in early)==503, 'totals '+scenario)
        cutoff = {'late_registration':7,'after_C3':3}.get(scenario,0)
        require(all(k==(0 if i<cutoff else n) for i,(k,n) in enumerate(early)), 'cutoff '+scenario)
        print(NEW[:7], block, scenario, pair['pair_outcome'], 'localised', localised, 'archive', archive,
              'registered before block', before_block(data,pair), 'all blocks', sum(k for k,_ in early),
              'issue', expected_kind)


if __name__ == '__main__':
    v, v32 = helpers()
    for rev in (OLD,NEW):
        files = v32.snapshot(rev,None)
        pins = v32 if rev==OLD else SimpleNamespace(ROOT=v32.ROOT, PREFIX=v32.PREFIX, COMMON=COMMON)
        evaluate = v.scorer(pins,files,rev)
        wire_checks(v,v32,rev,files,evaluate)
        if rev==NEW:
            current_checks(v32,evaluate)
