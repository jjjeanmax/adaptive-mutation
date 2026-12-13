"""Reproduce the v0.37 review of snapshot age and negative file-operation sessions."""
import json
from pathlib import Path

from workflow_queue_admission_fit.score import score as linux_score
from workflow_queue_transfer_review.score import upper_bound
from workflow_queue_transfer_review.verify import verify as verify_windows
from .score import check, score


HERE = Path(__file__).resolve().parent


def snapshot_ages():
    measured = HERE / 'measured'
    verified = score(measured)
    check(not verified['integrity_errors'] and verified == json.loads((HERE / 'result.json').read_bytes()),
          'paired status archive differs')
    states = {row['index']: row['active_at_use']['service'] for row in verified['sessions']}
    ages = {False: [], True: []}
    for line in (measured / 'predictions.jsonl').read_bytes().splitlines():
        row = json.loads(line)
        ages[states[row['index']]].append(row['used_ns'] - row['snapshot_ns'])
    return {name: {'count': len(values), 'min_ns': min(values), 'max_ns': max(values)}
            for name, values in [('active', ages[True]), ('finished', ages[False])]}


def risk(events, sessions):
    return {'sessions_with_alarm': events, 'wholly_negative_sessions': sessions,
            'one_sided_95_upper': upper_bound(events, sessions, 0.05)}


def file_operation_alarms():
    linux = linux_score()['whole_session_alarms']
    rates = {}
    for label, key in [('rule', 'q4/B'), ('learned', 'fit/B')]:
        cell = linux[key]
        rates['Linux/' + label] = risk(cell['negative_ever_positive'], cell['negative'])
    root = HERE.parent / 'workflow_queue_transfer_review'
    for folder, name in [('measured', 'Windows'), ('measured_qpc', 'Windows-QPC')]:
        verify_windows(qpc=folder == 'measured_qpc')
        counts = json.loads((root / folder / 'result.json').read_bytes())['session_false_alarm']
        for label, key in [('rule', 'rule/B'), ('learned', 'fit/B')]:
            cell = counts[key]
            rates[name + '/' + label] = risk(cell['false_alarms'], cell['wholly_negative'])
    return rates


if __name__ == '__main__':
    print(json.dumps({'snapshot_age_at_recorded_use': snapshot_ages(),
                      'negative_file_sessions_B': file_operation_alarms()}, indent=2))
