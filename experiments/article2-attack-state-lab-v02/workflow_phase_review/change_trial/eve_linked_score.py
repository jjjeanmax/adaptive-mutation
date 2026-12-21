"""Reproduce the exact decisions before looking at final ledger and receipt outcomes."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_linked as trial, run
from .eve_ownership_score import equal
from .eve_serial_score import summary
from ..evaluate import natural, pinned, require


ROOT = Path(__file__).with_name('eve_linked_measured')
HASHES = {
    'calls.jsonl': 'ae9c6cb9db2a5d0ce9a75b38ad0d6acb5c9ca505acf8ac65033af0558bca0257',
    'clock.json': 'c85ed31da69345e0756cbdef7319d5ad947f85202d6868b04476af7d7fb398bc',
    'first.jsonl': 'e65a0f6540e6aaa83474e1f91d7fa0a096a4c41a72393428451ae211cfb7ce45',
    'first_closed.jsonl': 'e9b9ab3390acf2910a5691ce541f5730edd7a2a86e402913ade413a7c11e081d',
    'first_lookups.jsonl': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'first_results.jsonl': '1d185b8cc3f11965b9f9d711f2af4280a4cfa07ecbfd3867459d25d0859157ff',
    'gates.jsonl': 'f36071db0d6e2f9e8dd9a0c26f4c59fc9697d71b86f504e8b49554b2bf358edd',
    'initial.jsonl': '8f133034dd60404d36d8c48d8bc859d0bb08a98f0ab9899a37d99cb7d2398a3b',
    'initial_closed.jsonl': '19351a30ce340a515e571365513126e3a1d8c8fd671bcb3400bb9eab51f89c31',
    'initial_lookups.jsonl': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'initial_results.jsonl': 'b18520ed3e1060714d11d95a86e5cd93d173546728a4f91bf6e6e034c50e01ad',
    'journal.jsonl': 'd88cd072fc3c7cbf6e532706d5b871364ac34758aa876eddcee0621fe3e0b79c',
    'mandates.jsonl': '022dcbb9444cde8fb82f650ca0231bb977590e9130973ca9fb86c834d0c00516',
    'open.jsonl': 'e6ced21474bb6075593b13eb830485769c2db441a742acf6587848dc720cae29',
    'open_closed.jsonl': '7267a466fb67e2a00dbab9e0dc85b1f0f18b9451a97b5c2940425d249e9e86bf',
    'open_lookups.jsonl': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'open_results.jsonl': '3440c536107b4059b5232e8ef462c1a28257efb8e8361ed1a321114b71aec85e',
    'repeat.jsonl': 'd876fad5c4748d96e707234ba00c948e1adf2e0235a32cbe224c47759d2a6fc5',
    'repeat_closed.jsonl': '8fca564d866cb77a5701f871bed345ff6d5bdb1b100369cb13798156371247f0',
    'repeat_lookups.jsonl': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'repeat_results.jsonl': '9114d5015ccf1b2fb6b67ed4957ea31ba183fd3b872a96805e6c66bf15c69765',
    'ticks.jsonl': '1e5c6447e859bec0dd5848a877da91d837fe5f6c19321eb76f82892ed655a6c0',
}


def load(root=ROOT):
    data = {n:pinned(root/n, digest) for n,digest in HASHES.items()}
    return {n.split('.')[0]:run.parse(raw) if n.endswith('.json') else [run.parse(s) for s in raw.splitlines()]
            for n,raw in data.items()}


def reproduce(logs):
    clock = logs['clock']
    require(clock['plan'] == trial.PLAN and clock['domain'].startswith(('QPC/','CLOCK_MONOTONIC/')),
            'wrong plan or clock')
    require(all(map(natural,clock['times'])) and sorted(clock['times']) == clock['times']
            and len(set(clock['ids'])) == len(clock['ids']), 'invalid time or duplicate id')
    times, ids = iter(clock['times']), iter(clock['ids'])
    streams = {n:iter(logs[n]) for n in ('calls','ticks','gates','journal','mandates',*trial.ARMS)}

    def now():
        return next(times)

    def call(peer,request):
        item = next(streams['calls'])
        raw = next(streams[{'reader':'journal','ledger':'mandates'}.get(peer,peer)])
        require(item['peer'] == peer and equal(item['request'],request) and equal(item['reply'],raw)
                and item['sent_ns'] == now() and item['arrived_ns'] == now(), 'call or source mismatch')
        return {k:x for k,x in item.items() if k != 'peer'}

    def save(name,row):
        require(equal(next(streams[name]),row), 'decision or gate mismatch')

    try:
        trial.perform(clock['domain'],now,lambda:next(ids),call,save,trial.schedule())
    except StopIteration:
        raise ValueError('incomplete replay') from None
    end = object()
    require(all(next(it,end) is end for it in (times,ids,*streams.values())), 'extra records')


def outcomes(logs, arm):
    revoked = {r['operation']:r['revoked'] for r in logs['mandates'] if r['op']=='review'}
    confirmed = {r['operation']:r['revoked'] for r in logs['mandates'] if r['op']=='confirm'}
    closed = {r['operation']:r['complete'] for r in logs[arm+'_closed']}
    receipts = {c['reply']['operation']:c['arrived_ns'] for c in logs['calls']
                if c['peer']==arm and c['reply']['part']==3}
    require(equal(revoked,confirmed) and closed.keys()==revoked.keys() and
            len(closed)==len(logs[arm+'_closed'])==len(logs['gates'])==256, 'incomplete endpoint')
    stats, broken = Counter(), Counter()
    ticks = {(r['index'],r['version'],r['lane']):r for r in logs['ticks'] if r['arm']==arm}
    delays, issue, returned, final = [], [], [], []
    for gate in logs['gates']:
        token, start, stamp = gate['operation'], gate['start_ns'], gate['checked_ns']
        allowed = not revoked[token]
        done = closed[token]
        require(done is gate['gates'][arm] and done == (token in receipts), 'gate and outcome disagree')
        stats['authorized' if allowed else 'withdrawn'] += 1
        stats['authorized_complete' if allowed else 'withdrawn_complete'] += int(done)
        delays.append(stamp-start)
        stats['budget_exceeded_at_gate'] += int(stamp-start>trial.s.BUDGET)
        if done:
            final.append(receipts[token]-start)
        if arm == 'open':
            continue
        row = ticks[gate['index'],gate['version'],gate['lane']]
        decision = row['decision']
        single = decision['phases']==['q0']
        notice = 'withdrawal_notice' in decision
        stats['q0'] += int(single)
        stats['ambiguous'] += int(len(decision['phases'])>1)
        stats['withdrawal_notice'] += int(notice)
        stats['wrong_notice'] += int(notice and allowed)
        stats['q0_but_withdrawn_at_gate'] += int(single and not allowed)
        stats['authorized_without_q0'] += int(allowed and not single)
        if arm != 'initial':
            for key, value in row['sources'].items():
                broken[key+'_'+value] += 1
        issue.append(row['issued_ns']-row['tick_ns'])
        returned.append(row['received_ns']-row['tick_ns'])
    return dict(counts=dict(stats), channel_reports=dict(broken), start_to_gate=summary(delays),
                start_to_final_receipt=summary(final) if final else None,
                tick_to_issue=summary(issue) if issue else None,
                tick_to_local_decode=summary(returned) if returned else None)


def score(logs):
    reproduce(logs)
    return dict(plan=trial.PLAN, budget_ns=trial.s.BUDGET, hashes=HASHES,
                scope='routine context only, revocation is not an incident phase',
                arms={a:outcomes(logs,a) for a in trial.ARMS})


if __name__ == '__main__':
    report = score(load())
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'changed result')
        print('linked decisions and receipts reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
