"""Verify selection effects and label leakage in the external event comparisons."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from ..pan_edits.audit import PINS, analyze, fetch_members, read_tables, require
from ..pan_edits.blind import build_tables
from ..registry_releases.public_events.coverage import CONTROL

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE.parent / name).read_bytes())


def pan_summary(saved):
    stats = saved['summary']
    observations, reference = build_tables(saved['pairs'])
    by_id = {row['join_key']: row for row in reference}
    features_by_id = {row['join_key']: row['features'] for row in observations}
    require(len(features_by_id) == len(by_id) == len(reference) == len(observations)
            and features_by_id.keys() == by_id.keys(), 'blind export keys differ')
    by_page = defaultdict(Counter)
    for row in observations:
        features = row['features']
        require(set(features) == {'operation', 'page'} and features['operation'] == 'save_edit',
                'unexpected input features in blinded export')
        by_page[features['page']][by_id[row['join_key']]['label']] += 1
    require(all(counts['regular'] == counts['vandalism'] for counts in by_page.values()),
            'paired observations not balanced within page')
    for pair in saved['pairs']:
        regular, vandalism = pair['regular_revision_sha256'], pair['vandalism_revision_sha256']
        require(by_id[regular]['label'] == 'regular' and by_id[vandalism]['label'] == 'vandalism'
                and features_by_id[regular] == features_by_id[vandalism],
                'matched pair lacks identical features and opposite labels')
    pairs = len(saved['pairs'])
    retained = stats['unanimous_distinct_categories']
    total = sum(retained.values())
    return {
        'population_by_label': stats['publisher_categories'],
        'retained_by_label': retained,
        'retained_rows': total,
        'constant_regular_correct_retained': retained['regular'],
        'retrospective_page_majority_correct_retained': total - pairs,
        'paired_rows': len(reference),
        'constant_regular_correct_paired': sum(r['label'] == 'regular' for r in reference),
        'pairs': pairs, 'pages_in_pairs': len(by_page),
        'pairs_both_correct_for_a_fixed_binary_operation_page_rule': 0,
        'annotation_only_votes_ge_five_correct': sum(
            (r['votes'] >= 5) == (r['label'] == 'vandalism') for r in reference),
        'annotation_only_votes_ge_five_by_label': dict(
            Counter(r['label'] for r in reference if r['votes'] >= 5)),
    }


def primary_pan(tables, saved):
    edits, gold, ballots = (tables[name] for name in ('edits.csv', 'gold-annotations.csv', 'annotations.csv'))
    stats, pairs = analyze(edits, gold, ballots)
    require({'summary': stats, 'pairs': pairs} == saved, 'original files do not reproduce the pair register')
    voters = defaultdict(set)
    for ballot in ballots:
        voters[ballot['editid']].add(ballot['annotatorid'])
    pages = {row['editid']: row['articleid'] for row in edits}
    counts = defaultdict(Counter)
    for row in gold:
        n = int(row['totalannotators'])
        if (row['class'] in ('regular', 'vandalism') and n >= 3 and
                n == len(voters[row['editid']]) and n == int(row['annotators'])):
            counts[pages[row['editid']]][row['class']] += 1
    sizes = Counter(sum(c.values()) for c in counts.values() if len(c) == 2)
    return {
        'number_of_mixed_pages_by_retained_size': {str(size): n for size, n in sorted(sizes.items())},
        'retained_rows_on_mixed_pages_before_pairing': sum(size * n for size, n in sizes.items()),
        'retrospective_page_majority_correct_retained': sum(max(c.values()) for c in counts.values()),
    }


def release_summary():
    ua = read('registry_releases/result.json')
    eslint = read('registry_releases/eslint_case/result.json')
    groups = [(ua['package'], ua['pairs'], CONTROL),
              (eslint['package'], [eslint['incident_pair']], eslint['preincident_control']['version'])]
    transfer = read('registry_releases/public_events/tag_transfer.json')
    rows = {(p['package'], r['version']): r for p in transfer['packages'] for r in p['releases']}
    roles = {}
    same = []
    for package, pairs, previous in groups:
        roles[package, previous] = 'preincident_control'
        for pair in pairs:
            keys = [(package, pair[field + '_release']) for field in ('compromised', 'remediation')]
            require(all(key not in roles for key in keys) and len(set(keys)) == 2, 'release counted twice')
            roles.update(zip(keys, ('compromised', 'remediation')))
            same.append(rows[keys[0]]['status'] == rows[keys[1]]['status'])
    require(roles.keys() == rows.keys(), 'release cohorts differ')
    intent = read('registry_releases/intent_result.json')['releases']
    return {
        'releases_by_role': dict(Counter(roles.values())),
        'repository_field_available_now_by_role': {
            role: sum(rows[k]['registry_version_repository_available'] for k, v in roles.items() if v == role)
            for role in sorted(set(roles.values()))},
        'tag_comparison_opportunities': len(same), 'pairs_with_same_tag_status': sum(same),
        'tag_status_counts': dict(Counter(r['status'] for r in rows.values())),
        'issue_comparison_opportunities': len(intent),
        'issue_exists_agrees_with_preparation_signal': sum(
            r['issue_created_before_release'] == (r['result'] == 'version_preparation_observed')
            for r in intent),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--metadata-dir', type=Path, help='directory with the three original PAN CSVs')
    source.add_argument('--fetch-pan', action='store_true', help='read the three pinned official ZIP members')
    parser.add_argument('--verify', action='store_true', help='check results for the supplied sources')
    args = parser.parse_args()
    saved = read('pan_edits/result.json')
    output = {'pan_register': pan_summary(saved), 'npm_registers': release_summary()}
    if args.metadata_dir or args.fetch_pan:
        data = ({name: (args.metadata_dir / name).read_bytes() for name in PINS}
                if args.metadata_dir else fetch_members())
        output['pan_primary'] = primary_pan(read_tables(data), saved)
    if args.verify:
        recorded = json.loads((HERE / 'result.json').read_bytes())
        require(all(value == recorded[key] for key, value in output.items()), 'review calculations differ')
    print(json.dumps(output, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
