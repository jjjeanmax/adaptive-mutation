"""Replay the passive interpretation against W-Q4-L's archived TEST receiver."""
import argparse
from collections import Counter
import gzip
import json
import math
from pathlib import Path

from workflow_queue_lineage.stream import PERIOD_NS
from .evaluate import evaluate
from .lab03_bridge import diagnose_lab03
from .relation import ACTIVE, ABSENT, UNKNOWN
from .stream import PhaseStream


HERE = Path(__file__).resolve().parent
TEST = HERE.parent / 'workflow_queue_admission_fit' / 'measured' / 'TEST'
CODES = ('A', 'B')
TICKS = 150


def build(*, compare_contexts=False):
    roster, predictions = [], []
    counts = {code: Counter() for code in CODES}
    action_counts = {}
    rejected_distributions = 0
    seen = set()
    archives = sorted(TEST.glob('g*.json.gz'))
    if len(archives) != 12:
        raise ValueError('incomplete TEST archive')
    for path in archives:
        with gzip.open(path, 'rt', encoding='utf-8') as file:
            data = json.load(file)
        if data['split'] != 'TEST':
            raise ValueError('unexpected cohort')
        for owner, sid in enumerate(data['sid']):
            if sid in seen:
                raise ValueError('reused session')
            seen.add(sid)
            rows = []
            # The archive has an enrolled caller and a local A/B queue only.
            # This identifier does not attribute the caller to a user or an incident.
            stream = PhaseStream('enrolled-caller/' + sid, sid, data['epoch'][owner],
                                 'local-file-service/A+B', data['boot_sha256'], 0, rows.append)
            roster.append({'binding': list(stream.key), 'origin_ns': 0,
                           'period_ns': PERIOD_NS, 'tick_count': TICKS})
            for _, actor, rev, source, receipt, _, items in data['reads']:
                if actor == owner:
                    outcome = stream.ingest({'type': 'snapshot', 'binding': stream.binding,
                                             'revision': rev, 'source_ns': source,
                                             'complete': True, 'items': items}, receipt)
                    if outcome != 'queued':
                        raise ValueError(f'{path.name}: registered snapshot rejected')
            stream.advance(TICKS * PERIOD_NS)
            expected = [r for r in data['events'] if r[1] == owner and r[2] == 'fit']
            if len(expected) != TICKS:
                raise ValueError('incomplete receiver roster')
            for row, (_, _, _, t, _, a, b, basis, probability) in zip(rows, expected, strict=True):
                if (row['tick_ns'], row['point'], row['work_basis']) != (t, dict(A=a, B=b), basis):
                    raise ValueError('work estimate differs from real-time receiver')
                for code in CODES:
                    if not math.isclose(row['work_probability'][code], probability[code],
                                        rel_tol=0, abs_tol=1e-12):
                        raise ValueError('calibrated probability differs from real-time receiver')
                    counts[code][row['work_at_snapshot'][code]] += 1
                # The receiver stored when W was issued. Q did not run at acquisition.
                predictions.append({**row, 'issued_ns': None,
                                    'telemetry': 'unavailable' if row['snapshot_ns'] is None else 'observed'})
                gate = diagnose_lab03(row)
                if gate['automatic_defender_action_authorized'] or gate['actions_executed']:
                    raise ValueError('diagnostic issued an action')
                rejected_distributions += int('distribution_invalid' in gate['hard_refusals'])
                for policy, action in gate['policy_actions'].items():
                    action_counts.setdefault(policy, Counter())[action] += 1
    if len(seen) != 24:
        raise ValueError('incomplete session roster')
    if compare_contexts:
        from .compare_context import compare
        outcome = compare(roster, predictions, [], timing_mode='retrospective')
        return {'series': 'W-Q4-L original TEST, retrospective paired context controls',
                'scheduled_pairs': len(predictions),
                'equal_candidate_sets': sum(r['context_only_phases'] == r['phases'] for r in predictions),
                'context_only_ambiguity': outcome['context_only']['by_context']['all']['ambiguous'],
                'context_and_work_ambiguity': outcome['context_and_work']['by_context']['all']['ambiguous'],
                'known_oracle_singletons': outcome['known_phase_reference']['by_context']['all']['singleton'],
                'known_phase_ticks': outcome['all_known_ticks'],
                'truth_exclusion_fraction_from_adding_work': outcome['truth_exclusion_fraction_from_adding_work']}
    assessment = evaluate(roster, predictions, [], timing_mode='retrospective')
    return {
        'series': 'W-Q4-L original TEST, retrospective phase interpretation',
        'archives': len(archives), 'sessions': len(seen), 'work_points_reproduced': 2*len(predictions),
        'probabilities_reproduced_abs_tol_1e-12': 2*len(predictions),
        'status_at_causal_snapshot': {c: {v: counts[c][v] for v in (ACTIVE, ABSENT, UNKNOWN)} for c in CODES},
        'phase_evaluation': assessment,
        'lab03_diagnostic': {'records': len(predictions), 'missing_distribution_refusals': rejected_distributions,
                             'policy_actions': action_counts, 'executed_actions': 0},
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save', action='store_true')
    parser.add_argument('--compare-context', action='store_true')
    options = parser.parse_args()
    result = build(compare_contexts=options.compare_context)
    path = HERE / ('context_controls_v1.json' if options.compare_context else 'result.json')
    if options.save:
        path.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n', encoding='utf-8')
    elif result != json.loads(path.read_text(encoding='utf-8')):
        raise SystemExit('archived result differs')
    print(json.dumps({k: v for k,v in result.items() if k != 'phase_evaluation'}))
    if not options.compare_context:
        print(json.dumps(result['phase_evaluation']['by_context']['all']))
