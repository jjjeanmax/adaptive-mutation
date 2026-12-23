"""Cross-application replay with fixed tables and aggregate-only output."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'cloud30'))
from past_role import answers, read, stream, ROLES, RULES, aws, require


REV = '18d3f248f4def592f4e86152c3fcb54506fbcbf6'
URL = f'https://raw.githubusercontent.com/ArielCyber/cloud_log_sampling/{REV}/TestOn/labeled_cloudtrail_a.zip'
SHA = 'd5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0'
TARGET = ('s3.amazonaws.com', 'ListBuckets')
SAVED = HERE / 'counts.json'


def deduplicate(rows):
    by_id = {}
    for row in rows:
        key = row['eventID']
        require(key and by_id.setdefault(key, row) == row, 'conflicting duplicate')
    return sorted(by_id.values(), key=lambda r: r['eventTime'])


def freeze(training):
    tables = [defaultdict(lambda: [0, 0]) for _ in range(3)]
    first = None
    for t, keys, y in stream(training):
        if first is None:
            first = t // 86400
        if t // 86400 >= first + 11:
            break
        if y in ROLES:
            for table, key in zip(tables, keys):
                table[key][ROLES.index(y)] += 1
    return tuple(dict(table) for table in tables)


def decisions(tables, rows):
    def public():
        for r in rows:
            require(r['eventTime'].endswith('Z') and len(r['eventTime']) == 20, 'UTC')
            item = {key: r[key] for key in ('eventSource', 'eventName', 'eventTime')}
            item['label'] = None
            if 'errorCode' in r:
                item['errorCode'] = True
            yield item
    for _, keys, _ in stream(public()):
        counts = [table.get(key, (0, 0)) for table, key in zip(tables, keys)]
        yield (int(keys[1] == TARGET), int(sum(counts[1]) > 0),
               int(sum(counts[2]) > 0), *answers(counts))


def aggregate(wire):
    require(sha256(wire).hexdigest() == SHA, 'unexpected test archive')
    with ZipFile(BytesIO(wire)) as archive:
        raw = json.loads(archive.read("merged_cloudtrail.json"))["Records"]
    rows = deduplicate(raw)
    require((len(raw), len(rows)) == (24087, 24079), 'test size')
    tables = freeze(read(aws.URL, aws.SIZE, aws.SHA256))
    require(tables[0][()] == [3714, 261] and tables[1][TARGET] == [90, 0], 'training')
    estimates = list(decisions(tables, rows))
    require(len(estimates) == len(rows), 'incomplete output')
    require(all(type(r['should_sample']) is bool for r in rows), 'invalid role')
    flipped = (dict(r, should_sample=not r['should_sample']) for r in rows)
    require(estimates == list(decisions(tables, flipped)), 'label dependence')
    counts = Counter((*p, int(not r['should_sample'])) for p, r in zip(estimates, rows))
    return dict(train_sha256=aws.SHA256, test_sha256=SHA,
                patterns=[[*key, value] for key, value in sorted(counts.items())])


def evaluate(raw):
    require(raw['test_sha256'] == SHA and raw['train_sha256'] == aws.SHA256, 'revisions')
    out = {}
    for name in ('target', 'all', 'known', 'unseen'):
        labels = [0, 0]
        shared = [0, 0]
        scores = {rule: [[0]*3 for _ in ROLES] for rule in RULES}
        for target, known, seen_history, *pred, role, n in raw['patterns']:
            require(all(type(v) is int and v in (0, 1)
                        for v in (target, known, seen_history, role))
                    and seen_history <= known and target <= known
                    and type(n) is int and n > 0 and len(pred) == 5
                    and pred[0] == 0 and all(type(p) is int and 0 <= p <= 2 for p in pred)
                    and (known or pred[1] == pred[3] == 2)
                    and (seen_history or pred[2] == pred[4] == 2), 'bad pattern')
            if ((name == 'target' and not target) or (name == 'known' and not known)
                    or (name == 'unseen' and known)):
                continue
            labels[role] += n
            shared[role] += seen_history*n
            for key, p in zip(RULES, pred):
                scores[key][role][2 if p == 2 else int(p != role)] += n
        passing = [k for k, v in scores.items() if all(
            t and 5*c >= 4*t and 20*e <= t for t, (c, e, _) in zip(labels, v))]
        out[name] = dict(totals=labels, seen_history=shared, scores=scores, passing=passing)
    require(out['target']['totals'] == [12, 12] and sum(out['all']['totals']) == 24079,
            'missing events')
    return out


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    source = cli.add_mutually_exclusive_group()
    source.add_argument('--live', action='store_true')
    source.add_argument('--test-archive', type=Path)
    opt = cli.parse_args()
    saved = json.loads(SAVED.read_text(encoding='utf-8'))
    if opt.live or opt.test_archive:
        with (opt.test_archive.open('rb') if opt.test_archive else urlopen(URL, timeout=60)) as f:
            require(aggregate(f.read(10485760)) == saved, 'aggregate mismatch')
    for key, result in evaluate(saved).items():
        print(key, result)
