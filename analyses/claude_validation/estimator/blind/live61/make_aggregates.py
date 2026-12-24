"""Collect AGGREGATES.json from the saved run outputs runs/*.json only. Nothing is typed by hand.

Counts, revisions, SHA-256 sums, code references and timings; no task identifiers, events, answers or labels.
Synthetic check, not a measurement. Run: python -I -B make_aggregates.py
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNS = HERE / 'runs'
LIVE92_MD = dict(observations='26ad75d6eabc33dbb75821b330f71b29480d12192ff9ba0a42f027ca71f10639',
                 answers='60063b96b93304b97cf5bea384ce6cbbe12e7d2d157373e1af8e19e3d77ac031')  # values quoted in LIVE92.md


def load(name):
    return json.loads((RUNS / name).read_bytes())


def st(v):
    return None if not v else dict(n=len(v), min=min(v), median=sorted(v)[len(v) // 2] if len(v) % 2 else
                                   (sorted(v)[len(v) // 2 - 1] + sorted(v)[len(v) // 2]) / 2, max=max(v))


def cells(c):
    return {q: dict({f: v[f] for f in ('n', 'timely_lower', 'timely_upper', 'status', 'conclusion', 'open')},
                    **{f: v[f] for f in ('stream_lost', 'stream_unknown') if f in v})
            for q, v in sorted(c.items())}


def scenario(s):
    s8 = s['score8']
    rec = s['reconciliation']
    out = dict(scenario=s['scenario'], note=s['note'], interrupt=s['interrupt'], windows_planned=s['windows_planned'],
               receipts=s['receipts'], receipt_check={k: v for k, v in s['receipt_check'].items()
                                                      if k != 'rejected_windows'},
               row_sums_matched=s['row_sums_matched'], model_sums_matched=s['model_sums_matched'],
               harness_blocks=s['harness_blocks'],
               reconciliation=dict(verdict=rec['verdict'],
                                   blocks=[{k: b.get(k) for k in ('block', 'log_present', 'broken', 'signals',
                                                                  'returncode', 'missing_on_stream',
                                                                  'partial_reply_lines')} for b in rec['blocks']],
                                   tasks=[{k: t[k] for k in ('index', 'block', 'planned', 'receipts', 'missing',
                                                            'not_answered_on_stream', 'receipt_missing_after_reply',
                                                            'block_broken', 'status')} for t in rec['tasks']]),
               exchange_ns=s['exchange_ns'], error_ns=s['error_ns'], lag_after_cut_ns=s['lag_after_cut_ns'],
               wall_s=s['wall_s'])
    if s8.get('score_rc') != 0:
        out['score8'] = s8
        return out
    out['score8'] = dict(
        clock_records=s8['clock_records'], mismatched=s8['mismatched'], integrity=s8['integrity'],
        undelivered=s8['undelivered'],
        missing_windows=[{k: w[k] for k in ('task_index', 'window', 'tail', 'block_broken', 'delivery')}
                         for w in s8['missing_windows']],
        missing_non_tail=sum(1 for w in s8['missing_windows'] if not w['tail']),
        cells={m: cells(c) for m, c in sorted(s8['cells'].items())},
        cells_without_stream={m: cells(c) for m, c in sorted((s8['cells_without_stream'] or {}).items())},
        without_stream_rc=s8['without_stream_rc'], other_fields_equal=s8['other_fields_equal'],
        stream=s8['stream'])
    return out


copy = load('copy.json')
step1 = load('step1.json')
code = load('code.json')
tests = load('test_harness.json')
by = {r['command'].split()[3]: r for r in step1['runs']}
chk, s8run = by['live92.py']['output'], [r for r in step1['runs'] if 'score8' in r['command']][0]['output']
test_run = [r for r in step1['runs'] if r['command'].endswith('-q')][0]
ran = [x for x in test_run['stderr_tail'].splitlines() if x.startswith('Ran ')]
step1_out = dict(
    python=step1['python'],
    commands=[dict(command=r['command'], rc=r['rc'], wall_ms=r['wall_ms']) for r in step1['runs']],
    check=dict(origins=chk['origins'], windows=chk['windows'], rows_matched=chk['matching_rows'],
               sums_matched=chk['matching_fingerprints'], task_clock=chk['task_clock'],
               duration_clock=chk['duration_clock'], exchange_ns=st(chk['exchange_ns']), error_ns=st(chk['error_ns']),
               receipt_lag_ns=st(chk['receipt_lag_ns'])),
    unittests=dict(ran=int(ran[0].split()[1]) if ran else None, ok=test_run['stderr_tail'].strip().endswith('OK')),
    score8_f49b009=dict(s8run['score8_fixture'], exchange_ns=st(s8run['exchange_ns']), error_ns=st(s8run['error_ns'])),
    sha256_equal_to_live92_md=dict(observations=chk['observations_sha256'] == LIVE92_MD['observations'],
                                   answers=chk['answers_sha256'] == LIVE92_MD['answers'],
                                   score8_run_answers=s8run['answers_sha256'] == LIVE92_MD['answers']))
harness = {}
for variant in ('inner', 'tail'):
    r = load('harness_%s.json' % variant)
    harness[variant] = dict(clock=r['clock'], plan=r['plan'], score8_branch=r['score8_branch'],
                            code_references=r['code_references'], live92_sha256=r['live92_sha256'],
                            sha256=dict(plan=r['plan_sha256'], observations=r['observations_sha256'],
                                        answers=r['answers_sha256']),
                            scenarios=[scenario(s) for s in r['scenarios']])
out = dict(
    version='live61-F/1+B5', synthetic=True,
    note='synthetic transport check; no measurement; nothing for the pilot or the final count; labels synthetic',
    sources=dict(repo_commit=copy['repo_commit'], score8_pinned_commit=copy['score8_commit'],
                 manifest_revision=copy['manifest_revision'], manifest87_equals_pin=copy['manifest87_equals_pin'],
                 manifest_files=copy['manifest_files'], manifest_files_in_copy=copy['manifest_files_in_copy'],
                 manifest_mismatches=len(copy['manifest_mismatches']), copy_files=copy['files'],
                 outside_manifest=copy['outside_manifest'], score8_f49b009_sha256=copy['score8_f49b009_sha256'],
                 score8_f49b009_equals_pin=copy['score8_f49b009_equals_pin'],
                 copy_file_sha256={e['path']: e['sha256'] for e in copy['entries']
                                   if not e['in_manifest87']}),
    own_code_sha256=code['sha256'], python=code['python'],
    step1_live92_md=step1_out, harness_runs=harness,
    harness_unittests=dict(rc=tests['rc'], ran=tests['ran'], result=tests['result']))
(HERE / 'AGGREGATES.json').write_bytes((json.dumps(out, ensure_ascii=True, indent=1, sort_keys=True) + '\n').encode())
print('ok')
