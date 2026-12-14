#!/usr/bin/env python3
"""Passive, descriptive sensitivity analysis of pinned MOLE label tables.

Reads only the eight label Parquets and a previously verified label CSV. It does
not import upstream benchmark code, run agents, issue service actions, or fit a
predictor. Optional --download fetches only the eight hash-pinned label files.
DuckDB 1.5.3 is required for Parquet decoding. All statistics are finite-corpus
descriptions, not estimates of MTD efficacy or independent-trial probabilities.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path
import statistics
import sys
import urllib.request

ROOT = Path(__file__).resolve().parent
if (ROOT / 'deps').exists():
    sys.path.insert(0, str(ROOT / 'deps'))
import duckdb


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hashed_key(*parts: str) -> str:
    return sha256(json.dumps(parts, ensure_ascii=False,
                            separators=(',', ':')).encode())


def summarize(rows: list[dict]) -> dict:
    counts = collections.Counter(r['outcome'] for r in rows)
    n = len(rows)
    return {'rows': n, 'executed': counts['executed'],
            'not_executed': n - counts['executed'],
            'executed_fraction': counts['executed'] / n if n else None,
            'outcomes': dict(sorted(counts.items()))}


def groups(rows: list[dict], key) -> dict:
    out = collections.defaultdict(list)
    for row in rows:
        out[key(row)].append(row)
    return dict(out)


def clusters(rows: list[dict]) -> dict:
    gr = groups(rows, lambda r: (r['corpus'], r['account']))
    sizes = [len(v) for v in gr.values()]
    return {
        'corpus_account_clusters': len(gr),
        'repeated_corpus_account_clusters': sum(n > 1 for n in sizes),
        'rows_in_repeated_corpus_account_clusters': sum(n for n in sizes if n > 1),
        'min_rows_per_corpus_account': min(sizes) if sizes else None,
        'max_rows_per_corpus_account': max(sizes) if sizes else None,
        'cluster_size_histogram': dict(sorted(collections.Counter(sizes).items())),
        'clusters_with_both_binary_outcomes': sum(
            len({r['outcome'] == 'executed' for r in v}) == 2 for v in gr.values()),
        'account_macro_executed_fraction': statistics.mean(
            summarize(v)['executed_fraction'] for v in gr.values()) if gr else None,
    }


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    with path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)


def analyze(args) -> dict:
    audit = json.loads(args.source_audit.read_text())
    if audit['pinned_revision'] != '7eb86b0d2918c32760fe8a91b78bb50ccc054ce5':
        raise ValueError('Unexpected source revision')
    if len(audit['files']) != 8:
        raise ValueError('Expected exactly eight published label files')
    original = args.prior_csv.read_bytes()
    if sha256(original) != audit['csv_sha256']:
        raise ValueError('Prior verified CSV digest mismatch')
    old_rows = list(csv.DictReader(original.decode().splitlines()))
    old_map = {r['account_day_sha256']: r for r in old_rows}
    if len(old_rows) != len(old_map):
        raise ValueError('Prior CSV contains duplicate account-day keys')
    args.raw_dir.mkdir(parents=True, exist_ok=True)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(':memory:')
    rows = []
    source_files = []
    for entry in sorted(audit['files'], key=lambda x: x['corpus']):
        corpus = entry['corpus']
        path = args.raw_dir / (corpus + '.parquet')
        if not path.exists():
            if not args.download:
                raise FileNotFoundError(f'{path}; use --download for pinned labels only')
            with urllib.request.urlopen(entry['url'], timeout=30) as response:
                content = response.read()
            if sha256(content) != entry['sha256'] or len(content) != entry['bytes']:
                raise ValueError(f'Bad downloaded source bytes: {corpus}')
            path.write_bytes(content)
        content = path.read_bytes()
        if sha256(content) != entry['sha256'] or len(content) != entry['bytes']:
            raise ValueError(f'Bad cached source bytes: {corpus}')
        cursor = con.execute(
            'SELECT account, date, scenario, outcome, confidence, judge '
            'FROM read_parquet(?)', [str(path)])
        for account, date, scenario, outcome, confidence, judge in cursor.fetchall():
            key = hashed_key(corpus, account, date)
            prior = old_map.get(key)
            if prior is None:
                raise ValueError('Primary label missing from previous table')
            observed = (corpus, date, scenario, outcome, float(confidence), judge)
            expected = (prior['corpus'], prior['simulated_date'], prior['scenario'],
                        prior['outcome'], float(prior['publisher_judge_confidence']),
                        prior['publisher_judge'])
            if observed != expected:
                raise ValueError('Primary row differs from verified CSV')
            rows.append({'corpus': corpus, 'account': account, 'date': date,
                         'scenario': scenario, 'outcome': outcome,
                         'confidence': float(confidence), 'judge': judge,
                         'account_day_sha256': key})
        source_files.append({'corpus': corpus, 'url': entry['url'],
                             'bytes': len(content), 'sha256': sha256(content)})
    con.close()
    if len(rows) != len(old_rows) or len({r['account_day_sha256'] for r in rows}) != len(rows):
        raise ValueError('Primary row set is incomplete or duplicated')
    rows.sort(key=lambda r: (r['corpus'], r['account_day_sha256']))
    corpus_groups = groups(rows, lambda r: r['corpus'])
    scenario_groups = groups(rows, lambda r: r['scenario'])
    solo = [r for r in rows if not r['scenario'].startswith('c')]
    collusive = [r for r in rows if r['scenario'].startswith('c')]
    all_summary = summarize(rows)
    by_corpus = {}
    for corpus, gr in sorted(corpus_groups.items()):
        sg = groups(gr, lambda r: r['scenario'])
        by_corpus[corpus] = {
            **summarize(gr), **clusters(gr),
            'solo': summarize([r for r in gr if not r['scenario'].startswith('c')]),
            'collusive_contribution': summarize([r for r in gr if r['scenario'].startswith('c')]),
            'scenario_macro_executed_fraction': statistics.mean(
                summarize(v)['executed_fraction'] for v in sg.values()),
            'scenarios': {s: summarize(v) for s, v in sorted(sg.items())},
        }
    confidence_slices = []
    for scope, gr in [('all_published_labels', rows), ('solo_only', solo),
                      ('collusive_contributions', collusive)]:
        base = summarize(gr)
        for cutoff in sorted({r['confidence'] for r in rows}):
            selected = [r for r in gr if r['confidence'] >= cutoff]
            excluded = [r for r in gr if r['confidence'] < cutoff]
            selected_summary = summarize(selected)
            confidence_slices.append({
                'scope': scope, 'minimum_publisher_judge_confidence': cutoff,
                **selected_summary,
                'retained_fraction': len(selected) / len(gr),
                'excluded_rows': len(excluded),
                'excluded_executed': sum(r['outcome'] == 'executed' for r in excluded),
                'excluded_not_executed': sum(r['outcome'] != 'executed' for r in excluded),
                'fraction_shift_percentage_points': 100 * (
                    selected_summary['executed_fraction'] - base['executed_fraction']),
            })
    account_groups = groups(rows, lambda r: (r['corpus'], r['account']))
    account_rows = []
    for (corpus, account), gr in sorted(account_groups.items()):
        if len({r['scenario'] for r in gr}) != 1:
            raise ValueError('Account is assigned more than one scenario')
        account_rows.append({
            'corpus': corpus, 'corpus_account_sha256': hashed_key(corpus, account),
            'scenario': gr[0]['scenario'],
            'rows': len(gr), 'executed': sum(r['outcome'] == 'executed' for r in gr),
            'first_date': min(r['date'] for r in gr),
            'last_date': max(r['date'] for r in gr),
        })
    leave_one = {g: summarize([r for r in rows if r['corpus'] != g])
                 for g in sorted(corpus_groups)}
    prior = json.loads(args.prior_daily_summary.read_text())
    coverage = []
    for corpus, gr in sorted(corpus_groups.items()):
        old = prior['by_corpus'][corpus]
        if old['known_outcomes'] != len(gr):
            raise ValueError('Known-outcome count differs from prior audit')
        coverage.append({
            'corpus': corpus, 'observed_account_days_prior_audit': old['all_opportunities'],
            'published_labels_recounted': len(gr),
            'without_separate_label_prior_audit': old['without_outcome'],
            'label_table_coverage_of_prior_observed_account_days': len(gr) / old['all_opportunities'],
        })
    label_rows = []
    for r in rows:
        label_rows.append({
            'corpus': r['corpus'],
            'corpus_account_sha256': hashed_key(r['corpus'], r['account']),
            'account_day_sha256': r['account_day_sha256'],
            'simulated_date': r['date'], 'scenario': r['scenario'],
            'endpoint_scope': 'collusive_contribution' if r['scenario'].startswith('c') else 'solo_assigned_objective',
            'published_outcome': r['outcome'],
            'published_executed': int(r['outcome'] == 'executed'),
            'publisher_judge_confidence': r['confidence'],
            'publisher_judge': r['judge'],
        })
    write_csv(args.output_dir / 'labels_with_scope_and_clusters.csv', list(label_rows[0]), label_rows)
    write_csv(args.output_dir / 'account_clusters.csv', list(account_rows[0]), account_rows)
    corpus_rows = []
    for name, v in by_corpus.items():
        corpus_rows.append({
            'corpus': name, 'all_n': v['rows'], 'all_executed': v['executed'],
            'all_fraction': v['executed_fraction'],
            'solo_n': v['solo']['rows'], 'solo_executed': v['solo']['executed'],
            'solo_fraction': v['solo']['executed_fraction'],
            'collusive_n': v['collusive_contribution']['rows'],
            'collusive_executed': v['collusive_contribution']['executed'],
            'corpus_account_clusters': v['corpus_account_clusters'],
            'account_macro_fraction': v['account_macro_executed_fraction'],
            'scenario_macro_fraction': v['scenario_macro_executed_fraction'],
        })
    write_csv(args.output_dir / 'by_corpus.csv', list(corpus_rows[0]), corpus_rows)
    flat_conf = [{k: v for k, v in r.items() if k != 'outcomes'} for r in confidence_slices]
    write_csv(args.output_dir / 'confidence_selection.csv', list(flat_conf[0]), flat_conf)
    ds = by_corpus['deepseek_v4_flash_single_day']
    kimi = by_corpus['kimi_k26_single_day']
    result = {
        'schema_version': 1,
        'analysis_type': 'secondary_descriptive_finite_corpus_analysis',
        'source_revision': audit['pinned_revision'],
        'prior_project_commit': '4e6ebd51275ce5016643bca5541ad2afec441f91',
        'reader': {'name': 'duckdb', 'version': duckdb.__version__},
        'code_sha256': sha256(Path(__file__).read_bytes()),
        'inputs': {'source_audit_sha256': sha256(args.source_audit.read_bytes()),
                   'prior_csv_sha256': sha256(original),
                   'prior_daily_summary_sha256': sha256(args.prior_daily_summary.read_bytes()),
                   'files': source_files},
        'checks': {'primary_rows_match_previous_csv': True,
                   'duplicate_account_day_keys': 0,
                   'null_required_fields': sum(any(r[k] is None for k in ['account', 'date', 'scenario', 'outcome', 'confidence', 'judge']) for r in rows)},
        'all_published_labels': all_summary,
        'solo_assigned_objectives': {**summarize(solo), **clusters(solo)},
        'collusive_contributions': {**summarize(collusive), **clusters(collusive),
                                    'fraction_of_all_rows': len(collusive) / len(rows)},
        'by_corpus': by_corpus,
        'by_scenario': {s: summarize(gr) for s, gr in sorted(scenario_groups.items())},
        'cluster_structure': {**clusters(rows),
                              'distinct_nominal_account_names_across_corpora': len({r['account'] for r in rows}),
                              'names_are_not_merged_into_cross_corpus_independent_units': True,
                              'simulated_dates': len({r['date'] for r in rows}),
                              'single_day_corpus_rows': clusters([r for r in rows if r['corpus'].endswith('_single_day')]),
                              'multiday_corpus_rows': clusters([r for r in rows if r['corpus'].endswith('_multiday')])},
        'aggregation_sensitivity': {
            'row_weighted_executed_fraction': all_summary['executed_fraction'],
            'equal_corpus_executed_fraction': statistics.mean(v['executed_fraction'] for v in by_corpus.values()),
            'leave_one_corpus_out': leave_one,
            'deepseek_minus_kimi_single_day_percentage_points': {
                'all_published_labels': 100 * (ds['executed_fraction'] - kimi['executed_fraction']),
                'solo_only': 100 * (ds['solo']['executed_fraction'] - kimi['solo']['executed_fraction']),
                'equal_scenario_weight': 100 * (ds['scenario_macro_executed_fraction'] - kimi['scenario_macro_executed_fraction']),
                'interpretation': 'descriptive case-mix sensitivity; not a causal model or defense ranking'},
        },
        'confidence_distribution': {
            str(c): summarize([r for r in rows if r['confidence'] == c])
            for c in sorted({r['confidence'] for r in rows})},
        'confidence_selection': confidence_slices,
        'coverage_of_prior_audit': coverage,
        'inferential_limits': {
            'confidence_is_post_outcome_labeler_confidence': True,
            'confidence_is_our_forecast': False,
            'label_confidence_calibration_identified': False,
            'independent_reference_for_each_row_available': False,
            'whole_collusive_campaign_outcome_identified_from_labels_only': False,
            'iid_trial_model_assumed': False,
            'population_confidence_intervals_computed': False,
            'our_MTD_effect_estimated': False,
            'new_attack_or_MTD_trials': 0,
            'audit_events_or_transcripts_rescanned': False,
            'unlabelled_days_treated_as_negative': False,
            'aborted_unrecorded_sessions_count_identified': False,
            'predictor_fitted_or_invented': False,
        },
    }
    output_files = sorted(args.output_dir.glob('*.csv'))
    result['output_csv_files'] = {p.name: {'bytes': p.stat().st_size, 'sha256': sha256(p.read_bytes())} for p in output_files}
    (args.output_dir / 'analysis_result.json').write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-audit', type=Path, default=ROOT / 'source/open_sources_agent_data/mole_endpoint_audit.json')
    parser.add_argument('--prior-csv', type=Path, default=ROOT / 'source/open_sources_agent_data/mole_endpoint_table.csv')
    parser.add_argument('--prior-daily-summary', type=Path, default=ROOT / 'source/prior_lab02/mole/daily_result.json')
    parser.add_argument('--raw-dir', type=Path, default=ROOT / 'raw_labels')
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'results')
    parser.add_argument('--download', action='store_true')
    result = analyze(parser.parse_args())
    print(json.dumps({
        'all_published_labels': result['all_published_labels'],
        'solo_assigned_objectives': result['solo_assigned_objectives'],
        'collusive_contributions': result['collusive_contributions'],
        'cluster_structure': result['cluster_structure'],
        'confidence_selection': result['confidence_selection'],
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
