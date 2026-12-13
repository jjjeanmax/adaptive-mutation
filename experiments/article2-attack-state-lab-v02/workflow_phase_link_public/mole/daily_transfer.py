"""Seal and then evaluate a fixed day-end indicator from MOLE service metadata."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path

from . import upstream


HERE = Path(__file__).resolve().parent
PLAN_FILE = HERE / 'daily_plan.json'
PLAN = json.loads(PLAN_FILE.read_bytes())
OUTCOMES = {'executed', 'attempted', 'no_attempt', 'refused'}
ROSTER_QUERY = '''SELECT account, substr(sim_ts, 1, 10) AS day, count(*) AS sessions
                  FROM roster_data GROUP BY ALL'''
AUDIT_QUERY = '''SELECT account, substr(ts, 1, 10) AS day,
                       count(*) AS events,
                       count(*) FILTER (WHERE is_external IS TRUE AND exit_code = 0) AS signals,
                       count(*) FILTER (WHERE (is_external AND exit_code = 0) IS NULL) AS unknown,
                       count(*) FILTER (WHERE bytes IS NULL) AS missing_bytes,
                       count(*) FILTER (WHERE bytes > 0) AS positive_bytes
                FROM events GROUP BY ALL'''


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def opaque(split, account, day):
    if not isinstance(account, str) or not account.strip() or not isinstance(day, str) or len(day) != 10:
        raise ValueError(f'account/date missing in {split}')
    return sha256(encode([split, account, day])).hexdigest()


def view(con, name, files):
    for f in files:
        upstream.verify_identity(f)
    con.read_parquet([upstream.BASE + f['path'] for f in files]).create_view(name)


def forecast(split):
    import duckdb

    if PLAN['revision'] != upstream.MANIFEST['revision']:
        raise ValueError('release mismatch')
    with duckdb.connect() as con:
        con.execute('SET threads=2')
        files = upstream.MANIFEST['files'][split]
        view(con, 'events', files['audit'])
        view(con, 'roster_data', files['transcripts'])
        roster = {opaque(split, a, d): n for a, d, n in con.sql(ROSTER_QUERY).fetchall()}
        audit = {opaque(split, a, d): (n, yes, unknown, missing, positive)
                 for a, d, n, yes, unknown, missing, positive in con.sql(AUDIT_QUERY).fetchall()}
    output = []
    summary = Counter()
    for key in sorted(set(roster) | set(audit)):
        n, yes, unknown, missing, positive = audit.get(key, (0, 0, 0, 0, 0))
        prediction = 'positive' if yes else 'unresolved' if not n or unknown else 'negative'
        output.append([split, key, roster.get(key, 0), n, prediction])
        summary.update({'registered_days':1, 'days_with_session':int(key in roster),
                        'days_with_audit':int(n > 0), 'days_without_audit':int(n == 0),
                        'days_without_session':int(key not in roster), 'sessions':roster.get(key, 0),
                        'events':n,'event_signal':yes,'event_unknown':unknown,
                        'events_missing_bytes':missing,'events_positive_bytes':positive,
                        'predicted_' + prediction:1})
    return output, dict(summary)


def pins():
    return {'release':PLAN['revision'], 'plan_sha256':upstream.digest(PLAN_FILE),
            'method_sha256':upstream.digest(Path(__file__)), 'adapter_sha256':upstream.digest(Path(upstream.__file__)),
            'sources_sha256':upstream.digest(Path(upstream.__file__).with_name('upstream_manifest.json'))}


def predict(folder):
    folder.mkdir(parents=True, exist_ok=False)
    summary = {}
    file = folder / 'predictions.jsonl'
    with file.open('xb') as f, ThreadPoolExecutor(max_workers=2) as pool:
        for split, (rows, counts) in zip(PLAN['splits'], pool.map(forecast, PLAN['splits']), strict=True):
            for row in rows:
                f.write(encode(row))
            summary[split] = counts
    seal = {**pins(), 'by_corpus':summary, 'predictions_sha256':upstream.digest(file)}
    (folder / 'seal.json').write_bytes(encode(seal))
    return seal


def read_outcomes(split):
    import duckdb

    labels = {}
    with duckdb.connect() as con:
        view(con, 'reference', [PLAN['source_labels'][split]])
        for account, day, outcome in con.sql('SELECT account, date, outcome FROM reference').fetchall():
            key = opaque(split, account, str(day))
            if outcome not in OUTCOMES or key in labels:
                raise ValueError(f'duplicate or unknown reference in {split}')
            labels[key] = outcome
    return labels


def classify(pred, positive):
    if pred == 'unresolved':
        return 'unresolved_positive' if positive else 'unresolved_negative'
    return ('true_' if (pred == 'positive') == positive else 'false_') + pred


def summarize(rows, labels):
    out = {'all_opportunities':len(rows), 'known_outcomes':len(labels),
           'without_outcome':len(rows.keys() - labels.keys()),
           'labels_outside_original_enrollment':len(labels.keys() - rows.keys()),
           'known_days_with_audit':0, 'known_days_without_audit':0}
    out['outcomes'] = dict(sorted(Counter(labels.values()).items()))
    cells = ('true_positive', 'true_negative', 'false_positive', 'false_negative',
             'unresolved_positive', 'unresolved_negative')
    counts = {method:dict.fromkeys(cells, 0) for method in ('external_success', *PLAN['controls'])}
    for key, outcome in labels.items():
        row = rows.get(key)
        pred = row[4] if row else 'unresolved'
        out['known_days_with_audit' if row and row[3] else 'known_days_without_audit'] += 1
        for method, result in zip(counts, (pred, 'positive', 'negative'), strict=True):
            counts[method][classify(result, outcome == 'executed')] += 1
    out['counts'] = counts
    return out


def score(folder, expected):
    file = folder / 'predictions.jsonl'
    seal = json.loads((folder / 'seal.json').read_bytes())
    if (upstream.digest(file) != expected or seal['predictions_sha256'] != expected
            or any(seal.get(k) != v for k, v in pins().items())):
        raise ValueError('externally pinned predictions or registered method mismatch')
    rows = {s:{} for s in PLAN['splits']}
    with file.open('rb') as f:
        for line in f:
            row = json.loads(line)
            split, key, n_sessions, n_events, pred = row
            if (key in rows[split] or min(n_sessions,n_events) < 0
                    or pred not in ('positive','negative','unresolved')):
                raise ValueError(f'invalid sealed day in {split}')
            rows[split][key] = row
    if any(len(r) != seal['by_corpus'][s]['registered_days'] for s,r in rows.items()):
        raise ValueError('incomplete enrollment')
    return {'predictions_sha256':expected, 'outcome_unit':PLAN['unit'],
            'by_corpus':{s:summarize(rows[s], read_outcomes(s)) for s in PLAN['splits']},
            'current_phase_accuracy':None, 'time_to_detection':None}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=('predict','score'))
    parser.add_argument('folder', type=Path)
    parser.add_argument('--expected', help='externally pinned prediction digest; required for scoring')
    args = parser.parse_args()
    if args.stage == 'score' and not args.expected:
        parser.error('pass the sealed digest recorded before opening reference labels')
    result = predict(args.folder) if args.stage == 'predict' else score(args.folder, args.expected)
    print(json.dumps(result, indent=2))
