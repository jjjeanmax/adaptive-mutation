"""Replay before joining the programmatic assignment journal. No use of private bits in replay."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import eve_blind as trial, run
from .eve_ownership_score import equal
from .eve_serial_score import summary
from ..evaluate import natural, pinned, require
from ..relation import PHASES


ROOT = Path(__file__).with_name('eve_blind_measured')
HASHES = {
    'calls.jsonl': '350f1cfd428ac9cf83465a874864806d67a1d843dda20d47265615ba8f3c8d85',
    'final.jsonl': '1a4558771d50ef43f36b187e59966d02cf4bc7ef4fcb63127a54332f9bb3c495',
    'frozen.json': 'cf994410c3ee24f049696438be197bfb304f22a70f5754d5e3e3af8529976f2f',
    'journal.jsonl': '8fc281cdd95d06439459d6c9ad6120dd54ca0605e2314a27cd6b1cdea63953cb',
    'predictions.jsonl': 'abaa0ec12c84741f782f04a5930f9a9939c899663644e0bb3406663f14280a97',
    'public.json': '7743078dfafc16a923ea3eb7a85be4ae18dab6e39a28e30661854a17daf79744',
    'reader.jsonl': 'e9d740f59c5d6ed249784d5bb970408296cd31fa0e6de8b8a49f339298c66e20',
    'truth.jsonl': '95da83517aaa1128eb366930b34e79369c25dee51e99a72a9fa5c1d733af1983',
}
BLOCKS = ('direct','mixed','equal')
METHODS = ('no_mechanism','known_pair','hypothesis','defensive','oracle_after_disclosure')


def load(root=ROOT, hashes=HASHES):
    raw = {n:pinned(root/n, digest) for n,digest in hashes.items()}
    data = {n.split('.')[0]:run.parse(s) if n.endswith('.json') else [run.parse(x) for x in s.splitlines()]
            for n,s in raw.items()}
    require(data['public']['truth_sha256']==hashes['truth.jsonl']
            and data['frozen']['predictions_sha256']==hashes['predictions.jsonl']
            and data['frozen']['calls_sha256']==hashes['calls.jsonl'], 'wrong commitments')
    return data


def reproduce(public, calls, reader, journal, predictions, frozen, *, protocol=None, permissions=None):
    require(public['plan']==(protocol.PLAN if protocol else trial.PLAN)
            and public['domain'].startswith(('QPC/','CLOCK_MONOTONIC/')),
            'incorrect plan or clock')
    streams = dict(calls=iter(calls), reader=iter(reader), consumer=iter(journal), estimates=iter(predictions))
    if protocol:
        streams['registry'] = iter(permissions)
    times = iter(t for r in predictions for t in (r['tick_ns'],r['issued_ns'],r['received_ns']))
    stamp = 0
    nonces = set()
    ends = {}
    seq = Counter()

    def mark(value):
        nonlocal stamp
        require(natural(value) and stamp<=value<=frozen['frozen_ns'], 'clock or causal order violation')
        stamp = value
        return value

    def call(peer, request):
        row = next(streams['calls'])
        actual = next(streams[peer])
        seq[peer] += 1
        nonce = actual['nonce']
        require(nonce not in nonces and row['peer']==peer and actual['seq']==seq[peer]
                and equal(dict(request,nonce=nonce),row['request']) and equal(row['reply'],actual)
                and all(actual[k]==v for k,v in request.items() if k not in ('data','approved','alternate')),
                'wrong call, reply or channel')
        nonces.add(nonce)
        mark(row['sent_ns'])
        mark(row['arrived_ns'])
        if peer=='reader' and actual['op']=='deliver':
            require(run.digest(bytes.fromhex(actual['data']))==actual['sha256'], 'wrong page hash')
            if actual['parts']==3:
                ends[actual['operation']] = row['sent_ns']
        if peer=='consumer':
            require(run.digest(bytes.fromhex(request['data']))==actual['sha256'], 'wrong received page')
        return row

    def save(row):
        require(equal(next(streams['estimates']),row), 'frozen forecast mismatch')

    try:
        trial.perform(public['jobs'],call,lambda:mark(next(times)),save,protocol=protocol)
    except StopIteration:
        raise ValueError('incomplete stream') from None
    end = object()
    require(all(next(it,end) is end for it in (*streams.values(),times)) and len(ends)==384, 'extra records')
    return ends


def metric(items, method):
    n = len(items)
    if not n:
        return dict(n=0,status='not_evaluable')
    correct = sum(row[method]==[row['label']] for row in items)
    ambiguous = sum(len(row[method])>1 for row in items)
    excluded = sum(row['label'] not in row[method] for row in items)
    timely = sum(row[method]==[row['label']] and row['in_time'] for row in items)
    status = 'meets_descriptive_targets' if 5*timely>=4*n and 20*excluded<=n else 'criteria_not_met'
    if method=='oracle_after_disclosure':
        timely, status = None, 'offline_only'
    return dict(n=n,correct=correct,wrong=n-ambiguous-correct,ambiguous=ambiguous,
                excluded=excluded,current_correct=timely,status=status)


def summarize(rows, *, methods=METHODS, focus='hypothesis'):
    by_task = {}
    for r in rows:
        by_task.setdefault((r['session'],r['task']),[]).append(r)
    change = {True: Counter(), False: Counter()}
    for pair in by_task.values():
        a,b = pair
        flip = a['label']!=b['label']
        counts = change[flip]
        counts['tasks'] += 1
        counts['both_current_correct'] += int(all(r['in_time'] and r[focus]==[r['label']] for r in pair))
        counts['second_correct'] += int(b[focus]==[b['label']])
        counts['predicted_change'] += int(a[focus]!=b[focus] and len(a[focus])==len(b[focus])==1)
    results = {}
    for method in methods:
        results[method] = dict(all=metric(rows,method),
            per_phase={p:metric([r for r in rows if r['label']==p],method) for p in PHASES},
            matched_q0={resource:metric([r for r in rows if r['label']=='q0' and r['resource']==resource],method)
                        for resource in ('directory','file')})
    return dict(methods=results, transitions=change[True], persistence=change[False],
                measured_accumulation_correct=sum(r['behavior_matches'] for r in rows),
                latency_ns={key:summary([r[key] for r in rows]) for key in ('delivery','issue','local_decode')},
                within_budget=sum(r['in_time'] for r in rows))


def evaluate(data, *, protocol=None):
    ends = reproduce(*(data[k] for k in ('public','calls','reader','journal','predictions','frozen')),
                     protocol=protocol,permissions=data.get('permissions'))
    raw = data['truth']
    require(equal([{k:t[k] for k in trial.PUBLIC} for t in raw],data['public']['jobs']), 'changed roster')
    jobs = {j['session']:j for j in raw}
    final = {r['operation']:r for r in data['final']}
    require(len(final)==len(data['final'])==len(data['predictions'])==384, 'missing result')
    blocks = {k:[] for k in BLOCKS}
    for r in data['predictions']:
        j = jobs[r['session']]
        bit = j['bits'][2*(r['version']-1)+j['tasks'].index(r['task'])]
        other = 'q5' if r['resource']=='file' else 'q3'
        label = other if bit else 'q0'
        d = r['estimate']
        token = r['operation']
        result = final.pop(token)
        require(all(r[k]==result[k] for k in trial.SCOPE) and d['automatic_defender_action_authorized'] is False,
                'wrong outcome or unsafe output')
        elapsed = r['received_ns']-r['start_ns']
        state = 'accumulating' if result['stored_bytes'] else 'no_observed_file'
        blocks[j['block']].append(dict(session=r['session'],task=r['task'],resource=r['resource'],label=label,
            no_mechanism=list(PHASES), known_pair=['q0',other], hypothesis=d['hypothesis'], defensive=d['phases'],
            oracle_after_disclosure=[label],behavior_matches=d['behavior']==state,
            in_time=elapsed<=trial.s.BUDGET and r['received_ns']<ends[token],
            delivery=elapsed,issue=r['issued_ns']-r['tick_ns'],local_decode=r['received_ns']-r['tick_ns']))
        if protocol:
            row = blocks[j['block']][-1]
            row.update(operation=token, slot_hypothesis=d['slot_hypothesis'], destination=d['destination'])
    require(all(len(values)==128 for values in blocks.values()),'missing or changed block')
    return blocks


def score(data):
    blocks = evaluate(data)
    return dict(scope='scripted assignments only, not verified autonomous incidents', plan=trial.PLAN,
                collector='4df03df84fd1b8adda0e400eebf2a73afb67dd68',pins=HASHES,budget_ns=trial.s.BUDGET,
                blocks={name:summarize(values) for name,values in blocks.items()})


if __name__ == '__main__':
    report = score(load())
    if sys.argv[1:]==['--verify']:
        require(equal(report,run.parse((ROOT/'summary.json').read_bytes())), 'blind replay changed')
        print('blind prefix predictions and assignment results reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
