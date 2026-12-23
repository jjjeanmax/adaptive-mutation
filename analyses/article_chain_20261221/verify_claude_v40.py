"""Reproduce the v3.3 accounting on in-memory copies of Claude's loopback logs.

Run with Python -B -I -S from a checkout containing the pinned Git object.
Uses the reviewed archive evaluator and literal constants only. No processes
of the experimental stand or protective actions are launched.
"""
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import tarfile
from types import ModuleType, SimpleNamespace

REV = '1e4e4fbcf07d868e224a9972d38f6b44cb29d3b5'
PREFIX = 'analyses/claude_validation/common/stand/'
CONTROL = 'controls_run_v33/controls-3500/'
ROOT = Path(__file__).resolve().parents[2]
PIN = 'aab267de0219885981266767f521c28add4abc33080b6772b199048e1e5c0b16'
HELPER = 'ba5c79cb8ad335ae68e71d43c4adc7828f5642ecbc53bf5ec5c2750c17540afc'
CO = 'coordinator.jsonl'


def require(valid, label):
    if not valid:
        raise ValueError(label)


def read():
    raw = subprocess.check_output(
        ['git', '--no-lazy-fetch', 'archive', '--format=tar', REV, '--', PREFIX+CONTROL,
         PREFIX+'evaluate_v3.py', PREFIX+'stand_common_v3.py'], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        files = {m.name[len(PREFIX):]: archive.extractfile(m).read().replace(b'\r\n', b'\n')
                 for m in archive if m.isfile() and m.name.startswith(PREFIX)}
    require(sha256(b''.join(k.encode()+b'\0'+files[k] for k in sorted(files))).hexdigest()==PIN, 'source')
    path = Path(__file__).with_name('verify_claude_v35.py')
    helper = path.read_bytes().replace(b'\r\n', b'\n')
    require(sha256(helper).hexdigest()==HELPER, 'reader')
    reader = ModuleType('reader')
    reader.__file__ = str(path)
    exec(compile(helper, str(path), 'exec'), vars(reader))
    reader.SCORERS[REV] = sha256(files['evaluate_v3.py']).hexdigest()
    info = SimpleNamespace(ROOT=ROOT, PREFIX=PREFIX, COMMON=sha256(files['stand_common_v3.py']).hexdigest())
    evaluate = reader.scorer(info, files, REV)
    logs = {k.split('/')[-1]: [json.loads(r) for r in raw.splitlines()] for k,raw in files.items()
            if k.startswith(CONTROL+'journals/') and k.endswith('.jsonl')}
    return evaluate, logs, json.loads(files[CONTROL+'evaluation.json'])


def journal(logs, role):
    rows, = [v for k,v in logs.items() if k.startswith(role+'-')]
    return rows


def renumber(rows):
    for i,r in enumerate(rows,1):
        r['seq'] = i


def blocks(logs):
    return {r['control']:r['block'] for r in logs[CO] if r['event']=='declare_block'}


def duplicate(logs, location, original):
    """Maintain all later cut numbers so each cut still identifies its own row."""
    def first(name):
        return next(r['request_id'] for r in journal(logs,'meter') if r['event']=='request'
                    and r['block']==blocks(logs)[name] and r['status']=='ok')
    rows = journal(logs,'service')
    at = first(location)
    record, = [r for r in rows if r.get('request_id')==at]
    rows.insert(record['seq'],dict(record, request_id=first(original)))
    renumber(rows)
    for r in logs[CO]:
        if (r['event']=='cut_ack' and r['node_clock_id']==record['clock_id']
                and r['cut_seq']>record['seq']):
            r['cut_seq'] += 1


def late_service(logs):
    rows = logs[CO]
    hello = next(r for r in rows if r.get('node_role')=='service' and r['event']=='role_hello')
    end = next(r for r in rows if r['event']=='block_end' and r['block']==blocks(logs)['C3'])
    stamp = {k:end[k] for k in ('mono_ns','perf_ns','wall_utc_ns')}
    rows.insert(end['seq'],dict(hello, node_clock_id='service-abcdef012345', **stamp))
    renumber(rows)


def drop_ack(logs):
    rows = logs[CO]
    ack, = [r for r in rows if r['event']=='cut_ack' and r.get('node_role')=='service'
            and r['block']==blocks(logs)['C3']]
    rows.remove(ack)
    renumber(rows)


def rows(result):
    return {r['control']:r for r in result['prefix']['blocks']}


def pair(result, name):
    return next(r['pair_outcome'] for r in result['pairs'] if r['control']==name)


def matches(data, result, name):
    """Independently count accessible requests and matching service replies in this block."""
    boundary = rows(result)[name]['boundaries']
    def confirmed(role):
        entries = journal(data,role)
        clock = entries[0]['clock_id']
        n = boundary[clock]
        rec = entries[n-1]
        require(rec['seq']==n and rec['event']=='cut' and rec['block']==blocks(data)[name],role)
        return entries[:n]
    ids = [r['request_id'] for r in confirmed('meter') if r['event'] in ('request','request_outside_window')
           and r['block']==blocks(data)[name] and r['status']=='ok']
    replies = [r['request_id'] for r in confirmed('service') if r['event']=='answer']
    return sum(replies.count(x)==1 for x in ids),len(ids)


def replay():
    evaluate, original, saved = read()
    baseline = evaluate(deepcopy(original))
    require(all(v==saved[k] for k,v in baseline.items()),'saved evaluation')
    initial = rows(baseline)
    require(len(initial)==7 and baseline['integrity']['accepted'], 'original')
    for b,r in initial.items():
        co = [z for z in original[CO] if z.get('block')==r['block']]
        def ns(event):
            stamp, = [z['perf_ns'] for z in co if z['event']==event]
            return stamp
        round_ns = max(z['perf_ns'] for z in co if z['event']=='cut_ack')-ns('cut_sent')
        block_ns = ns('block_end')-ns('block_start')
        require((round_ns,block_ns)==(r['cut_round_coordinator_ns'],r['block_duration_coordinator_ns']), b)
        if b in ('C2','C7'):
            require(r['status']=='boundary_not_confirmed' and r['pair_outcome_prefix']=='unknown',b)
        else:
            require(r['status']=='confirmed' and pair(baseline,b)==r['pair_outcome_prefix'],b)
        print(b,r['status'],r['pair_outcome_prefix'],'coordinator ns (cut, block)',round_ns,block_ns)

    good, unknown, missing = 'success','unknown','boundary_not_confirmed'
    def verify(case, action, n, final, prefix, count):
        data = deepcopy(original)
        action(data)
        res = evaluate(deepcopy(data))
        svc = res['service_confirmation']
        row = rows(res)['C3']
        require((svc['ok_requests_confirmed_once'], svc['ok_requests'])==(n,503),case)
        require(pair(res,'C3')==final and row['pair_outcome_prefix']==prefix,case)
        require(row.get('confirmed_once_in_block')==count,case)
        if count is None:
            require(row['status']==missing,case)
        else:
            require(row['status']=='confirmed' and row['ok_requests_in_block']==72, case)
            require(matches(data,res,'C3')==(count,72),case+' separate C3 count')
            require(row['earlier_blocks_not_checked']==['C2'],case)
        print(case, n,'/503, C3 final',final,'prefix',prefix,count,row.get('failure_kinds'))
        return data,res

    verify('original',lambda d:None,503,good,good,72)
    verify('C3 repeat',lambda d:duplicate(d,'C3','C3'),502,unknown,unknown,71)
    verify('C4 repeat',lambda d:duplicate(d,'C4','C4'),502,unknown,good,72)
    verify('C3 id in C4',lambda d:duplicate(d,'C4','C3'),502,unknown,good,72)
    _,late = verify('registration after C3',late_service,503,unknown,good,72)
    require(all(rows(late)[b]['status']==missing for b in ('C4','C5','C6','C7')),'late')
    verify('missing C3 service acknowledgement',drop_ack,503,good,unknown,None)

    # C2 lost its *recipient* boundary. Its service and meter both confirmed
    # their own cuts, so checking service answers needs no C2 recipient data.
    require(matches(original,baseline,'C2')==(72,72),'C2 control')
    data,modified = verify('C2 repeat',lambda d:duplicate(d,'C2','C2'),502,unknown,good,72)
    second,third = (rows(modified)[b] for b in ('C2','C3'))
    require(second['status']==missing and matches(data,modified,'C2')==(71,72),'C2 discrepancy')
    for role in ('meter','service'):
        clock = journal(data,role)[0]['clock_id']
        require(second['boundaries'][clock] < third['boundaries'][clock],role)
    require(third['integrity_accepted'] and not third['failure_kinds'],'v3.3 skips available C2 check')
    print('C2 confirmed meter and service: 71/72, yet v3.3 preliminary C3 integrity is accepted')


if __name__ == '__main__':
    replay()
