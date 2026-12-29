"""Audit paired counts independently with a direct join over the supplied case verdicts."""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
import duckdb

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture217b as ref


def run(target, folder):
    ref.pin(target, 'train')
    con = duckdb.connect(config={'threads': 2, 'memory_limit': '1500MB', 'preserve_insertion_order': False})
    labels = con.sql("""
        SELECT OrgId::INT, IncidentId::BIGINT, min(IncidentGrade)
        FROM read_csv(?, header=true, all_varchar=true, sample_size=1024)
        GROUP BY 1,2
        HAVING count(*)=count(IncidentGrade) AND min(IncidentGrade)=max(IncidentGrade)
        AND min(IncidentGrade) IN ('TruePositive','BenignPositive')
    """, params=[str(target)]).fetchall()
    ref.pin(target, 'train')
    labels = {(o, k): name == 'TruePositive' for o, k, name in labels}
    seal = json.loads((HERE/'sealed319.json').read_bytes())
    summary = json.loads((HERE/'score319.json').read_bytes())
    times = {}
    digest = sha256()
    with gzip.open(folder/'anchors.gz', 'rb') as f:
        for line in f:
            digest.update(line.replace(b'\r\n', b'\n'))
            key, label, t, *_ = json.loads(line)
            if label is None:
                times[tuple(key)] = t
    ref.check(digest.hexdigest() == seal['anchors'], 'changed anchors')
    pairs = []
    digest = sha256()
    with gzip.open(folder/'predictions.gz', 'rb') as f:
        for line in f:
            digest.update(line.replace(b'\r\n', b'\n'))
            a, b = json.loads(line)
            ka, kb = tuple(a[0]), tuple(b[0])
            if {labels.get(ka), labels.get(kb)} == {True, False}:
                pos, neg = (a[1], b[1]) if labels[ka] else (b[1], a[1])
                pairs.append((ka[0], times[kb]-times[ka], pos, neg))
    ref.check(digest.hexdigest() == seal['predictions'] and len(pairs) == 1054, 'paired data')
    leader = ref.Counter(o for o, *_ in pairs).most_common(1)[0][0]
    audit = []
    for i, variant in enumerate(summary['variants']):
        t = variant['microseconds']
        counts = {}
        for group, rows in (
                ('all', pairs),
                ('separated', [r for r in pairs if r[1] >= t]),
                ('separated_other_orgs', [r for r in pairs if r[1] >= t and r[0] != leader])):
            n = ref.Counter()
            for _, _, pos, neg in rows:
                a, b = pos[i], neg[i]
                p, q = a[2]/a[3], b[2]/b[3]
                n['different_batch'] += a[0] != b[0]
                n['neither'] += not a[0] and not b[0]
                n['both_strict'] += p >= .95 and q <= .05
                n['both_forced'] += p >= .5 > q
                n['reversed_forced'] += q >= .5 > p
                a0, b0 = pos[i%2], neg[i%2]
                n['base_forced'] += a0[2]/a0[3] >= .5 > b0[2]/b0[3]
                n['base_reversed'] += b0[2]/b0[3] >= .5 > a0[2]/a0[3]
                n['pairs'] += 1
            if group == 'all':
                for k, v in n.items():
                    if not k.startswith('base_'):
                        ref.check(variant['opposite'][k] == v, k)
            counts[group] = n
        audit.append(counts)
    file = HERE/'verified319.json'
    if file.exists():
        ref.check(json.loads(file.read_bytes()) == audit, 'recalculation')
    else:
        with file.open('x', encoding='utf8', newline='\n') as f:
            print(json.dumps(audit, indent=2, sort_keys=True), file=f)
    print(audit[6])


if __name__ == '__main__':
    run(*map(Path, sys.argv[1:]))
