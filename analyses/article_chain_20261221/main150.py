"""Audit one completed local stage 1 series. No actuator, simulator or stand imports."""
from collections import Counter
import json
from pathlib import Path
import sys
import zipfile
from trial150 import PLAN, SECOND, event, forecast, need, one, sha, tasks

LABELS = {'regular': 'A', 'additional': 'B'}
DEADLINE = 3*SECOND


def verified(data, manifest, expected):
    info = json.loads(manifest)
    entries = info['entries']
    need(set(entries) == set(data) and len(data) == info['files'])
    lines = ''.join(v['sha256'] + '  ' + k + '\n' for k, v in sorted(entries.items()))
    need(sha(lines.encode()) == info['list_sha256'] == expected)
    need(sum(map(len, data.values())) == info['bytes'])
    for k, v in data.items():
        need(entries[k] == dict(bytes=len(v), sha256=sha(v)))


def bound(rows, decl):
    return [r for r in rows if all(r.get(k) == decl[k] for k in ('block','task','operation','session'))]


def delivery(rec, coord, decl):
    records = bound(rec, decl)
    start = event(records, 'open', decl['block'])
    need(start['message_sha256'] == decl['open_message_sha256'])
    covered = event(records, 'deadline_covered', decl['block'])
    ack = event(bound(coord, decl), 'coverage_confirmed', decl['block'])
    marker = one(r for r in rec if r['seq'] == covered['covering_seq'])
    need(covered['open_seq'] == start['seq'] < marker['seq'] < covered['seq'])
    need(ack['covered_seq'] == covered['seq'] and marker['seq'] == ack['covering_seq'])
    need(ack['recipient_clock_id'] == marker['clock_id'] == covered['clock_id'] == start['clock_id'])
    need(marker['mono_ns'] - start['mono_ns'] == covered['since_open_mono_ns']
         == ack['since_open_mono_ns'] and covered['since_open_mono_ns'] >= DEADLINE)
    declared = {p['part']: p['sha256'] for p in decl['parts']}
    need(set(declared) == {1, 2, 3} and len(decl['parts']) == 3)
    parts = [r for r in records if r['event'] == 'part']
    need([r['part'] for r in parts] in ([1, 2], [1, 2, 3]))
    for r in parts:
        need(start['seq'] < r['seq'] < covered['seq'] and r['clock_id'] == start['clock_id'])
        need(0 <= r['mono_ns'] - start['mono_ns'] < DEADLINE)
        need(r['payload_sha256'] == declared[r['part']])
    denied = [r for r in records if r['event'] == 'refusal']
    renewed = [r for r in records if r['event'] == 'renewal']
    need(all(r['status'] == 410 for r in denied))
    retry_ns = None
    if renewed:
        reject = one(denied)
        retry = one(r for r in parts if r['part'] == reject['part'])
        need(reject['seq'] < one(renewed)['seq'] < retry['seq'])
        retry_ns = retry['perf_ns']-reject['perf_ns']
        need(retry_ns >= 0)
    return dict(delivered=len(parts) == 3, rejected=len(denied), renewals=len(renewed), retry_ns=retry_ns)


def verify_use(decl, ctl, exe, rec, coord):
    b = decl['block']
    order = [event(ctl, k, b) for k in ('decide_received', 'observe_received', 'forecast_received',
                                       'decision', 'decision_sent', 'action_ack')]
    need(all(a['seq'] < c['seq'] for a, c in zip(order, order[1:])))
    first, _, _, decision, sent, ack = order
    received = event(exe, 'apply_received', b)
    reply = event(coord, 'decide_reply', b)
    need(reply['executed'] and decision['execute'] and reply['reply_status'] == ack['reply_status'] == 'ok')
    need(sent['message_sha256'] == received['message_sha256'])
    need(ack['apply_seq'] == received['seq'] and ack['executor_clock_id'] == received['clock_id'])
    need(len({r['decision_id'] for r in (decision, sent, received, ack, reply)}) == 1)
    elapsed = ack['perf_ns']-first['perf_ns']
    u = ctl[0]['clocks']['perf_counter']['resolution_ns']
    need(elapsed > 0 and u > 0)
    labels = [r for r in coord if r['event'] == 'declare' and r['block'] == b]
    need(len(labels) == len(ack['results']) == len(decision['assigned']) == 2)
    result = {}
    for d in labels:
        key = d['key']
        expected = one(r['action'] for r in decision['assigned'] if r['key'] == key)
        a = one(r for r in ack['results'] if r['key'] == key)
        need(all(one(r['action'] for r in obj['actions'] if r['key'] == key) == expected
                 for obj in (received, reply)))
        applied = one(r for r in exe if r['event'] == 'action_applied' and r['block'] == b and r['key'] == key)
        need(applied['seq'] == a['applied_seq'] and applied['decision_id'] == decision['decision_id'])
        need(expected == applied['action'] == a['action'] and expected in ('switch_variant','no_change'))
        rotations = [r for r in bound(rec, d) if r['event'] == 'rotation']
        if expected == 'switch_variant':
            rotation = one(rotations)
            instruction = event(bound(exe, d), 'rotate_sent', b)
            need(instruction['seq'] == applied['rotate_sent_seq'] and instruction['key'] == key)
            need(instruction['message_sha256'] == rotation['message_sha256'])
            need(instruction['decision_id'] == decision['decision_id'])
            need(rotation['seq'] == a['rotation_seq'] == applied['rotation_seq'])
            need(rotation['decision_id'] == decision['decision_id'] and a['confirmed'] and applied['confirmed'])
            need(rotation['clock_id'] == applied['recipient_clock_id'])
            need(applied['reply_status'] == 200 and rotation['seq'] > event(rec, 'observe', b)['seq'])
        else:
            need(not rotations and a['rotation_seq'] is None and applied['rotation_seq'] is None)
            need(not any(r['event'] == 'rotate_sent' for r in bound(exe, d)))
        after = any(r['event'] == 'part' and r['part'] == 3 and r['seq'] < change['seq']
                    for change in rotations for r in bound(rec, d))
        result[LABELS[d['side']]] = dict(rotated=len(rotations), after_delivery=int(after),
                                        **delivery(rec, coord, d))
    need(set(result) == {'A', 'B'})
    need(sum(r['rotated'] for r in result.values()) ==
         sum(r['event'] == 'rotation' and r['block'] == b for r in rec))
    return dict(elapsed_ns=elapsed, held=elapsed+u <= SECOND//4, **result)


def check_client(client, rec, task):
    observed = [r for r in bound(rec, task) if r['event'] in ('probe','part','renewal','refusal')]
    replies = [r for r in bound(client, task) if r['event'] == 'answer']
    need(len(replies) == len(observed) > 0)
    need(sorted(r['ack_seq'] for r in replies) == sorted(r['seq'] for r in observed))
    for reply in replies:
        hit = one(r for r in observed if r['seq'] == reply['ack_seq'])
        need(reply['recipient_clock_id'] == hit['clock_id'])
        need(hit.get('part') == reply.get('part'))
        need(reply['status'] == (410 if hit['event'] == 'refusal' else 200))
        need(reply['action'] == dict(probe='probe', part='attempt', renewal='renew',
                                     refusal='attempt')[hit['event']])
    return len(replies)


def scan(data):
    runs = json.loads(data['runs.json'])
    need(runs['run_kind'] == 'main' and runs['stage'] == 1 and runs['estimator'] is None)
    need(runs['plan_sha256'] == sha(data['plan.json']) == PLAN and len(runs['runs']) == 48)
    plans = json.loads(data['plan.json'])['blocks']
    rows = []
    for run in runs['runs']:
        need(run['completed'] and run['error'] is None and len(run['blocks']) == 3)
        need(all(c['returncode'] == 0 for c in run['children']))
        folder = run['run'] + '/'

        def journal(path):
            name = one(k for k in data if k.startswith(folder + path) and k.endswith('.jsonl'))
            records = [json.loads(line) for line in data[name].splitlines()]
            need([e['seq'] for e in records] == list(range(1, len(records)+1)))
            need(len({r['clock_id'] for r in records}) == 1)
            return records

        coord = journal('journals/coordinator')
        srv = journal('journals/service-')
        rec = journal('journals/recipient-')
        meter = journal('journals/meter-')
        ctl = journal('loop/controller-')
        exe = journal('loop/executor-')
        fore = journal('loop/forecaster-')
        for b in run['blocks']:
            key = b['control']
            spec = one(p for p in plans if p['control'] == key)
            path = f"blocks/block-{b['order']:03d}.json"
            raw = data[folder + path]
            need(sha(raw) == run['block_files'][path])
            row = json.loads(raw)
            block = row['block']
            logged = event(coord, 'block_file', block)
            need(logged['file_sha256'] == sha(raw) and logged['file'] == path and logged['status'] == 'written')
            need(key == row['control'] == row['row']['control'])
            need(row['row']['integrity_accepted'] and row['row']['status'] == 'confirmed')
            d = event(coord, 'declare_block', block)
            need(all(d[k] == spec[k] for k in
                     ('control','policy','cell','b_state','rate','position','triple')))
            need(d['pilot_mode'] == spec['mode'] == b['mode'])
            need(run['triple'] == spec['triple'] and b['order'] == spec['position'])
            decision = event(ctl, 'decision', block)
            need(decision['pilot_mode'] == spec['mode'] and decision['policy'] == spec['policy'])
            need(run['decisions'][key]['decision_id'] == decision['decision_id'])
            need(run['decisions'][key]['executed'] and run['decisions'][key]['status'] == 'ok')
            fc = forecast(srv, event(fore, 'load_forecast', block),
                          event(ctl, 'forecast_received', block), decision, spec['rate'])
            effects = verify_use(d, ctl, exe, rec, coord)
            _, prefixes, _ = tasks(rec, coord, decision)
            planned = [r for r in meter if r.get('block') == block and r['event'] == 'request'
                       and r['planned']]
            need(len(planned) == 8)
            checked = 0
            for task in (r for r in coord if r['event'] == 'declare' and r['block'] == block):
                client = journal('journals/client-' + task['task'] + '.jsonl')
                checked += check_client(client, rec, task)
                group = bound(planned, task)
                need(len(group) == 4 and {r['request_id'] for r in group} == set(task['request_ids']))
                records = bound(srv, task)
                for request in group:
                    hits = [r for r in records if r.get('request_id') == request['request_id']]
                    accept = event(hits, 'accept', block)
                    answer = event(hits, 'answer', block)
                    need(accept['seq'] == answer['accept_seq'] and answer['reply_written'])
                    need(request['latency_ns'] == request['answered_perf_ns'] - request['sent_perf_ns'])
            eligible = [r['status'] == 'ok' and r['latency_ns']+r['latency_uncertainty_ns']
                        <= SECOND//10 for r in planned]
            effect = effects['A']['delivered'] and not effects['B']['delivered']
            rows.append(dict(key=key, cell=d['cell'], mode=b['mode'], triple=d['triple'],
                             forecast=fc, met=sum(eligible), joint=effect and all(eligible), replies=checked,
                             prefix=row['row']['pair_outcome_prefix'], counts=[
                                 [side,label,sum(e['received_ns'] < 800_000_000 for e in lines)]
                                 for side,label,lines in prefixes], **effects))
    need(len({r['key'] for r in rows}) == len(rows) == 144)
    return rows


def report(rows):
    results = {}
    for cell in ('c1','c2','c3','c4'):
        selected = [r for r in rows if r['cell'] == cell]
        triples = sorted({r['triple'] for r in selected})
        need(len(triples) == 12 and len(selected) == 36)
        op = {}
        by_mode = {}
        for mode in 'KPD':
            s = [one(r for r in selected if r['mode'] == mode and r['triple'] == tri)
                 for tri in triples]
            by_mode[mode] = s
            act = {}
            for role in 'AB':
                act[role] = {k:sum(r[role][k] for r in s)
                             for k in ('rotated','delivered','renewals','rejected','after_delivery')}
            op[mode] = dict(blocks=len(s), actions=act, met=sum(r['met'] for r in s),
                            max_ns=max(r['elapsed_ns'] for r in s),
                            within=sum(r['held'] for r in s),
                            covered=sum(r['forecast']['covered'] for r in s),
                            joint=sum(r['joint'] for r in s),
                            prefix_consistent=sum((r['prefix'] == 'success') == r['joint'] for r in s))
        pairs = {}
        for first, second in ('KP','KD','PD'):
            a, b = by_mode[first], by_mode[second]
            pairs[first+second] = dict(
                b_delivered=sorted(Counter(str(int(l['B']['delivered'])) + str(int(r['B']['delivered']))
                                           for l, r in zip(a,b)).items()),
                a_changed_rejections=sum(l['A']['rejected'] != r['A']['rejected'] for l,r in zip(a,b)))
        results[cell] = dict(modes=op, paired=pairs)
    waits = sorted(r['A']['retry_ns'] for r in rows if r['A']['retry_ns'] is not None)
    return dict(cells=results, retry_ns=waits, task_counts=Counter(
        f'{role}/{label}/{count}' for r in rows for role,label,count in r['counts']),
        d_range_ns=[min(r['elapsed_ns'] for r in rows), max(r['elapsed_ns'] for r in rows)],
        sum_abs_error=sum(abs(r['forecast']['error']) for r in rows),
        sum_error=sum(r['forecast']['error'] for r in rows),
        matched_replies=sum(r['replies'] for r in rows),
        within_250ms=sum(r['held'] for r in rows), planned_within_100ms=sum(r['met'] for r in rows),
        forecast_covered=sum(r['forecast']['covered'] for r in rows),
        forecast_separated=sum(r['forecast']['separated'] for r in rows))


def audit(data):
    rows = scan(data)
    result = report(rows)
    result['input_files'] = len(data)
    result['sha256_list'] = sha(''.join(sha(data[k]) + '  ' + k + '\n' for k in sorted(data)).encode())
    return result


def read_path(path):
    folder = Path(path)
    if folder.is_dir():
        return {p.relative_to(folder).as_posix():p.read_bytes() for p in folder.rglob('*') if p.is_file()}
    with zipfile.ZipFile(folder) as archive:
        need(len(archive.namelist()) == len(set(archive.namelist())))
        need(sum(f.file_size for f in archive.infolist()) < 200_000_000)
        return {k:archive.read(k) for k in archive.namelist()}


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3):
        sys.exit('usage: main150.py DIRECTORY_OR_ARCHIVE [SHA256SUMS.json]')
    evidence = read_path(sys.argv[1])
    if len(sys.argv) == 3:
        pinned = json.loads(Path(__file__).with_suffix('.json').read_bytes())['sha256_list']
        verified(evidence, Path(sys.argv[2]).read_bytes(), pinned)
    print(json.dumps(audit(evidence), indent=2, sort_keys=True))
