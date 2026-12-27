"""Passive archive-level checks of the HCRL Aion releases for research.
Read only public anonymized metadata. No networking, player data or action codes in output.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path


OLD = '(before) Network measures features.csv'
NEW = '(after) Network measures features.csv'
GROUP = '(before) Group activities features.csv'
COUNTS = '(before) Player actions features.csv'
DETECTIONS = 'BotDetectionLog_2010.12.21_2011.03.21.tsv'
SHA = {
    OLD: 'a8ce4abcf070c11f246eced94a70d4609a68b77f444be2deab8ae77e0920b819',
    NEW: '3c76e485265bd9ed3150c5a22240741bf2a2bfb1920ce52fceb96c9b3a3498a4',
    GROUP: '280b88c30c4d25016305a3af2eefef412971aa1d1f60c430916e5334838e3054',
    COUNTS: '6c66ffaacefd411a1ff86e0f86fac5c3cea8f85c7b6dec572126d76de218285f',
    DETECTIONS: '8c093a448ca07dcce85086ba74ea521f64379e32452f1095d549eeee56b629a2',
}


def labels(folder, name):
    out = {}
    with (folder / name).open('rb') as f:
        h = next(f).rstrip().split(b',')
        if h[:2] != [b'Actor', b'A_Acc'] or h[-1] != b'Type':
            raise ValueError('Unexpected label columns')
        for raw in f:
            a, b, rest = raw.rstrip().split(b',', 2)
            tag = rest.rsplit(b',', 1)[1]
            if (a, b) in out or tag not in [b'Bot', b'Human'] or not a or not b:
                raise ValueError('Invalid labels')
            out[a, b] = int(tag == b'Bot')
    return out


def collisions(buckets):
    c = Counter(groups=len(buckets))
    for human, bot in buckets.values():
        c['human'] += human
        c['bot'] += bot
        if human and bot:
            c['shared_groups'] += 1
            c['shared_human'] += human
            c['shared_bot'] += bot
            c['minimum_errors'] += min(human, bot)
    return c


def check_actions(folder, name, old, new, strict):
    rows = Counter()
    groups = {k: defaultdict(lambda: [0, 0]) for k in ('before', 'after', 'consistent')}
    by_code = defaultdict(lambda: [0, 0])
    by_day = defaultdict(lambda: [0, 0])
    first = {}
    days, actors, accounts, all_codes = set(), set(), set(), set()
    known = {a for a, _ in old}
    with (folder / name).open('rb') as f:
        h = next(f).strip()
        if h != (b'Act_time,Log_ID,Actor,A_Acc' if name == GROUP else b'Actor,A_Acc,Log_ID,count'):
            raise ValueError('Unexpected action columns')
        for raw in f:
            rows['total'] += 1
            if name == GROUP:
                ts, code, a, b = raw.strip().split(b',')
                day = datetime.fromisoformat(ts.decode('ascii')).date().isoformat()
                days.add(day)
                bucket = code
            else:
                a, b, code, value = raw.strip().split(b',')
                bucket = code, int(value)
            all_codes.add(code)
            key = a, b
            if key not in old:
                rows['mismatch' if a in known else 'unknown_actor'] += 1
                continue
            rows['linked'] += 1
            groups['before'][bucket][old[key]] += 1
            groups['after'][bucket][new[key]] += 1
            if b not in strict:
                continue
            actors.add(key)
            accounts.add(b)
            y = old[key]
            groups['consistent'][bucket][y] += 1
            by_code[code][y] += 1
            if name == GROUP:
                by_day[day, code][y] += 1
                if b not in first or ts < first[b][0]:
                    first[b] = ts, day, y, {code}
                elif ts == first[b][0]:
                    first[b][-1].add(code)
    rows['consistent_actors'] = len(actors)
    rows['consistent_accounts'] = len(accounts)
    rows['codes'] = len(all_codes)
    if rows['total'] != rows['linked'] + rows['mismatch'] + rows['unknown_actor']:
        raise ValueError('Unbalanced row coverage')
    out = {k: collisions(v) for k, v in groups.items()}
    if days:
        first_day = defaultdict(lambda: [0, 0])
        first_code = defaultdict(lambda: [0, 0])
        excluded = 0
        for ts, day, y, codes in first.values():
            if len(codes) != 1:
                excluded += 1
                continue
            code, = codes
            first_day[day, code][y] += 1
            first_code[code][y] += 1
        out['ambiguous_first'] = excluded
        out['first_by_code'] = collisions(first_code)
        out['first_by_day_code'] = collisions(first_day)
        if sum(sum(v) for v in first_day.values()) + excluded != len(accounts):
            raise ValueError('Unbalanced first event coverage')
        out['by_day_code'] = collisions(by_day)
        out['period'] = [min(days), max(days), len(days)]
    out['by_code'] = collisions(by_code)
    out['coverage'] = rows
    return out


def detection_log(folder):
    observations = defaultdict(set)
    days = Counter()
    n = 0
    with (folder / DETECTIONS).open('rb') as f:
        for raw in f:
            ts, key = raw.strip().split(b'\t')
            if not (len(ts) == 18 and ts[:14].isdigit() and ts[14:15] == b'.'
                    and ts[15:].isdigit() and key.isdigit()):
                raise ValueError('Unexpected detection schema')
            day = ts[:8]
            days[day] += 1
            n += 1
            observations[key].add(day)
    dates = [datetime.strptime(d.decode(), '%Y%m%d').date().isoformat() for d in days]
    return dict(rows=n, keys=len(observations), period=[min(dates), max(dates), len(dates)],
                repeated_days=sum(len(v) > 1 for v in observations.values()),
                key_days=sum(map(len, observations.values())))


def audit(folder):
    for name, digest in SHA.items():
        with (folder / name).open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != digest:
                raise ValueError(f'Unexpected SHA-256 for {name}')
    old, new = labels(folder, OLD), labels(folder, NEW)
    if old.keys() != new.keys():
        raise ValueError('Unpaired label keys')
    labels_per_account = defaultdict(set)
    c = Counter(pairs=len(old))
    for key in old:
        labels_per_account[key[1]].update([old[key], new[key]])
        c['before_bot'] += old[key]
        c['after_bot'] += new[key]
        c['bot_to_human'] += old[key] > new[key]
        c['human_to_bot'] += old[key] < new[key]
    strict = {who for who, tags in labels_per_account.items() if len(tags) == 1}
    c['accounts'] = len(labels_per_account)
    c['consistent_accounts'] = len(strict)
    c['consistent_bot_accounts'] = sum(labels_per_account[w] == {1} for w in strict)
    c['consistent_actors'] = sum(b in strict for _, b in old)
    return dict(sha256=SHA, labels=c, event_code=check_actions(folder, GROUP, old, new, strict),
                code_and_count=check_actions(folder, COUNTS, old, new, strict),
                detection_log=detection_log(folder))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true', help='Create the aggregate file once')
    args = parser.parse_args()
    target = Path(__file__).with_suffix('.json')
    payload = (json.dumps(audit(args.folder), indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        with target.open('xb') as f:
            f.write(payload)
    elif target.read_bytes().replace(b'\r\n', b'\n') != payload:
        raise ValueError('Stored audit differs')
    print(hashlib.sha256(payload).hexdigest())
