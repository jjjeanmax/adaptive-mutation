"""Score consumer receipts against the two independent destination ledgers and work intervals."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from workflow_phase_endpoint_trial.study import DEPTH, FRAME, ROLES
from .study import CONDITIONS, DEADLINE, PERIOD, REPEATS, TICKS


def check(ok, message):
    if not ok:
        raise ValueError(message)


def score(folder):
    raw = (folder / 'predictions.jsonl').read_bytes()
    pin = sha256(raw).hexdigest()
    freeze = json.loads((folder / 'freeze.json').read_bytes())
    check(pin == freeze['predictions_sha256'], 'prediction digest mismatch')
    sessions = [json.loads(line) for line in raw.splitlines()]
    reference = json.loads((folder / 'reference.json').read_bytes())
    check(reference['predictions_sha256'] == pin and freeze['frozen_ns'] < reference['opened_ns'],
          'opening sequence mismatch')
    grid = Counter((s['kind'], s['condition']) for s in sessions)
    check(grid == {(k,c):REPEATS for k in ('directory','file') for c in CONDITIONS}, 'allocation mismatch')
    seen = set()
    seen_sessions = set()
    report = {}
    evidence_lags = {c:[] for c in CONDITIONS}
    for i, (session, truth) in enumerate(zip(sessions, reference['sessions'], strict=True)):
        check(i == session['sequence'] == truth['sequence'], 'unexpected pairing')
        sid = session['binding'][1]
        check(sid not in seen_sessions, 'reused session')
        seen_sessions.add(sid)
        condition = session['condition']
        counts = report.setdefault(condition, dict.fromkeys(('tasks','scheduled_ticks','received_ticks',
            'baseline_timely_correct','baseline_ambiguous','timely_correct','timely_wrong','any_wrong_during_work',
            'no_singleton_during_work','closed_after_end','missing_ticks','first_timely_after_enrichment'),0))
        jobs = {j['operation_id']:j for j in truth['execution']}
        check(set(truth['receivers']) == set(ROLES) and len(jobs) == 2, 'missing destination or work record')
        roles = {r['operation_id']:role for role,r in truth['receivers'].items()}
        check(set(roles) == set(jobs) == set(session['tasks']), 'mismatched task keys')
        check(max(j['start_ns'] for j in jobs.values()) < min(j['end_ns'] for j in jobs.values()),
              'work did not overlap')
        for op, task in session['tasks'].items():
            check(op not in seen, 'reused operation token')
            seen.add(op)
            role, job = roles[op], jobs[op]
            dest = truth['receivers'][role]
            check(dest['digest'] == sha256(FRAME * DEPTH).hexdigest() and dest['pages'] == DEPTH and
                  dest['received_ns'] < freeze['frozen_ns'], 'invalid destination reference')
            target = 'q0' if role == 'service_record' else ('q3' if session['kind'] == 'directory' else 'q5')
            start, end = job['start_ns'], job['end_ns']
            sent = task['sent']
            baseline_tick = task['baseline_tick']
            rows = task['rows']
            check(0 < start < end and len(rows) <= TICKS, 'invalid reference or too many receipts')
            tick_grid = {task['origin_ns'] + j*PERIOD for j in range(1,TICKS+1)}
            ticks = [r['tick_ns'] for r in rows]
            check(len(set(ticks)) == len(ticks) and set(ticks) <= tick_grid and ticks == sorted(ticks),
                  'duplicate or foreign receipt')
            check(all(r['tick_ns'] <= r['issued_ns'] <= r['received_ns'] <= freeze['frozen_ns'] for r in rows),
                  'invalid receiver chronology')
            events = [s for s in sent if s['event']['source_id'] == 'egress']
            check(events and all(s['event']['body']['task_id'] == op for s in sent), 'wrong task feed')
            baseline = next(r for r in rows if r['tick_ns'] == baseline_tick)
            check(baseline['received_ns'] <= min(s['before_ns'] for s in events), 'baseline used later input')
            during = [r for r in rows if start <= r['tick_ns'] <= r['received_ns'] < end]
            single = [r for r in during if len(r['phases']) == 1]
            correct = [r for r in single if r['phases'] == [target] and r['received_ns'] <= start + DEADLINE]
            incorrect = [r for r in single if r['phases'] != [target]]
            close = next(s for s in sent if s['event']['source_id'] == 'lifecycle')
            closed = [r for r in rows if r['task_applicability'] == 'closed']
            check(close['event']['body']['asof_ns'] == end and all(r['tick_ns'] >= end for r in closed),
                  'closure predates task end')
            counts['tasks'] += 1
            counts['scheduled_ticks'] += TICKS
            counts['received_ticks'] += len(rows)
            counts['missing_ticks'] += TICKS - len(rows)
            counts['baseline_ambiguous'] += len(baseline['phases']) > 1
            counts['baseline_timely_correct'] += (baseline in during and baseline['phases'] == [target]
                                                  and baseline['received_ns'] <= start + DEADLINE)
            counts['no_singleton_during_work'] += not single
            counts['timely_correct'] += bool(correct)
            counts['timely_wrong'] += any(r['received_ns'] <= start + DEADLINE for r in incorrect)
            counts['any_wrong_during_work'] += bool(incorrect)
            counts['closed_after_end'] += bool(closed)
            if correct:
                first = min(r['received_ns'] for r in correct)
                # Take the start of the independent source's first send, not a fictional intake timestamp.
                evidence_lags[condition].append(first - min(s['before_ns'] for s in events))
                counts['first_timely_after_enrichment'] += first >= min(s['before_ns'] for s in events)
    return {'sessions':len(sessions), 'tasks':len(seen), 'predictions_sha256':pin,
            'reference_sha256':sha256((folder / 'reference.json').read_bytes()).hexdigest(),
            'clock':freeze['clock'], 'deadline_ns':DEADLINE, 'period_ns':PERIOD, 'conditions':report,
            'first_timely_from_start_of_context_send_ns': {
                k: {'count':len(v), 'min':min(v), 'median':median(v), 'max':max(v)} if v else {'count':0}
                for k,v in evidence_lags.items()},
            'independent_production_phase_intervals':0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    if args.verify:
        check(result == json.loads((args.folder / 'result.json').read_bytes()), 'published counts differ')
    print(json.dumps(result, indent=2, allow_nan=False))
