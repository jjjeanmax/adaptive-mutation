"""Paired offline stress test on original call packets. No incident or latency measurement."""
import argparse
from collections import Counter
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parent
LAB = 'experiments/article2-attack-state-lab-v02'
REVS = {'before':'ccd02e76496bb53af28a021ebfc950b36abffd04', 'after':'ac2caa3971242cd722020a3740c456b5707fb285'}
MODES = ('clean', 'foreign', 'before_tick', 'at_tick', 'no_claim',
         'swapped', 'swapped_with_ticket', 'swapped_ticket_at_tick')


def check(ok):
    if not ok:
        raise ValueError('replay invariant failed')


def measure(source):
    sys.path.insert(0, str(Path(source)/LAB))
    from workflow_phase_review.change_trial.eve_origin_score import trial, run, INDEX, equal
    from workflow_phase_review.evaluate import pinned
    root = HERE.parents[1] / LAB / 'workflow_phase_review/change_trial/eve_origin_measured'
    index = run.parse(pinned(root/'index.json', INDEX))

    def load(name):
        return pinned(root/name, index[name])

    plan = run.parse(load('public.json'))
    seal = run.parse(load('frozen.json'))
    check(all(index[k+'.jsonl'] == seal['pins'][k] for k in ('calls','predictions')))
    calls = iter(map(run.parse, load('calls.jsonl').splitlines()))
    archived = [run.parse(line) for line in load('predictions.jsonl').splitlines()]
    times = iter(t for p in archived for t in (p['tick_ns'],p['issued_ns'],p['received_ns']))
    saved = []
    previous = {}

    seen = set()

    def call(peer, req):
        row = next(calls)
        nonce = row['reply']['nonce']
        check(nonce not in seen and row['peer'] == peer and equal(row['request'],dict(req,nonce=nonce)))
        seen.add(nonce)
        return row

    def assess(observers, identity, current, prefix, audits, origins, proof, other, now):
        view = trial.f.frames(identity, current, prefix)
        view.update(trial.t.extra(view, audits, current))
        trial.parents('joined', view, origins, proof, other, len(prefix))
        stamp = current['arrived_ns']
        tick = now()
        key = identity['binding'][1],identity['task_id']
        version = current['reply']['version']
        if version == 1:
            previous[key] = view
        results = {}
        for mode, observer in observers.items():
            swapped = mode.startswith('swapped') and version == 2
            test_view = view
            if swapped:
                # Invert the current source for every task, without reading a reference.
                test_view = dict(view)
                for src in ('anchors','orders'):
                    test_view[src] = dict(view[src],items=[])
                trial.parents('inverted', test_view, origins, proof, other, len(prefix))
            for src, body in test_view.items():
                if mode == 'no_claim' and src in ('orders','anchors'):
                    body = dict(body, items=[])
                observer.receive(current['reply']['nonce']+'-'+src, src, body, stamp)
            ticket_copy = (mode in ('swapped_with_ticket','swapped_ticket_at_tick')
                           and view['orders']['items'])
            if version == 2 and len(prefix) == 1 and (mode in ('before_tick','at_tick','foreign') or ticket_copy):
                # A fabricated partial register from an older operation arrives
                # after the current snapshot. It uses no reference labels.
                old = previous[key]
                when = old['orders']['asof_ns']+1
                check(when < origins[0]['sent_ns'] and stamp < tick)
                target = view['dispatch']['items'][0]['root']
                if mode == 'foreign':
                    target = 'unrelated-'+target
                if ticket_copy:
                    # Preserve the ID, move approval before the launch. The
                    # earlier version did not really contain this ticket.
                    src = 'orders'
                    claim = dict(view['orders']['items'][0],approved_ns=when)
                elif view['orders']['items']:
                    src = 'anchors'
                    claim = dict(root=target, case_ref='extra-case', confirmed_ns=when)
                else:
                    check(bool(view['anchors']['items']))
                    src = 'orders'
                    claim = dict(root=target, ticket='extra-order', approved_ns=when)
                extra = dict(old[src], asof_ns=when, complete=False, items=[claim])
                observer.receive('extra-partial',src,extra,tick if mode.endswith('at_tick') else stamp)
            decision = observer.decide(tick)
            pair = decision['phases']
            check(len(pair) in (1,2))
            if len(pair)==2:
                check(decision['valid_until_ns'] is None)
            else:
                check(decision['valid_until_ns'] > tick)
            results[mode] = pair
        return dict(results=results, tick_ns=tick, issued_ns=now(), received_ns=now())

    with patch.object(trial,'ARMS',MODES), patch.object(trial,'assess',assess):
        trial.perform(plan['jobs'],plan['domain'],call,lambda:next(times),saved.append)
    check(next(times,None) is None and next(calls,None) is None and len(saved)==len(archived)==2048)
    check(len(seen)==19968 and len(previous)==512)

    # Reference inputs are opened only after the paired streams have been computed.
    orders = list(map(run.parse,load('orders.jsonl').splitlines()))
    check(index['orders.jsonl']==plan['orders_sha256'])
    mechanisms = {}
    for page in map(run.parse,load('consumer_final.jsonl').splitlines()):
        k = 'q3' if page['query_key'] is not None else 'q5'
        check(mechanisms.setdefault(page['operation'],k)==k)
    check(len(mechanisms)==1024)
    totals = {}
    for row, original in zip(saved,archived,strict=True):
        check(all(row[k]==original[k] for k in ('session','task','operation','version','part','tick_ns','index','slot')))
        check(orders[row['index']]['index'] == row['index'])
        check(row['results']['clean']==original['results']['joined']['phases'])
        k = mechanisms[row['operation']]
        y = 'q0' if orders[row['index']]['route'][row['slot']]=='local' else k
        cell = 'v%d_cut%d'%(row['version'],row['part'])
        summary = totals.setdefault(cell, {})
        for mode, options in row['results'].items():
            check(options in (['q0'],[k],['q0',k]))
            bins = summary.setdefault(mode,Counter())
            bins['pair' if len(options)>1 else 'correct' if y in options else 'wrong'] += 1
            bins[y] += 1
            bins['excluded'] += int(y not in options)
            bins['routine_as_incident'] += int(y=='q0' and options==[k])
            bins['incident_as_routine'] += int(y!='q0' and options==['q0'])
    return dict(index=INDEX, calls=len(seen), tasks=len(previous), by_cut=totals)


def run_both():
    result = {}
    for name, rev in REVS.items():
        cmd = ['git','-C',str(HERE.parents[1]),'archive','--format=zip',rev,'--',':(glob)'+LAB+'/**/*.py',
               ':(glob)experiments/article3-mutation-selection-lab-v03/**/*.py']
        with tempfile.TemporaryDirectory() as path:
            with zipfile.ZipFile(io.BytesIO(subprocess.check_output(cmd))) as z:
                z.extractall(path)
            run = [sys.executable,'-X','utf8','-B','-S',__file__,'--tree',path]
            result[name] = json.loads(subprocess.check_output(run))
    check(result['before']['index']==result['after']['index'])
    for name, record in result.items():
        for cut, summary in record['by_cut'].items():
            for mode, counts in summary.items():
                ambiguous = mode=='no_claim' or (name=='after' and cut.startswith('v2') and
                             (mode=='before_tick' or (mode=='at_tick' and cut.endswith('2'))))
                if mode.startswith('swapped') and cut.startswith('v2'):
                    recovered = name=='after' and (mode=='swapped_with_ticket' or
                                  (mode=='swapped_ticket_at_tick' and cut.endswith('2')))
                    check(counts['incident_as_routine']==256 and counts['q0']==256)
                    check(counts['routine_as_incident']==(0 if recovered else 256))
                    check(counts.get('pair',0)==(256 if recovered else 0))
                    check(counts['excluded']==counts['wrong']==(256 if recovered else 512))
                else:
                    check(counts.get('pair' if ambiguous else 'correct')==512 and not counts['excluded'])
    return dict(methods=REVS, results=result,
                scope='Offline paired software test using ORIGIN service traffic and injected partial '
                      'registers. Synthetic purpose, no intervention, no new live delivery times.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tree')
    parser.add_argument('--verify',action='store_true')
    args = parser.parse_args()
    if args.tree:
        print(json.dumps(measure(args.tree)))
    else:
        report = run_both()
        if args.verify:
            check(report==json.loads(Path(__file__).with_name('incident_histories.json').read_bytes()))
            print('OK 2048 paired cuts, 8 software conditions, 2 revisions')
        else:
            print(json.dumps(report,indent=2,sort_keys=True))
