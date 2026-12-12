"""Verify exact public synthetic incident-observable joins against separate operational tables."""
import csv
from datetime import datetime
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import tarfile
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
ANSWERS = 'https://ndownloader.figshare.com/files/24857828'
ANSWER_SHA = 'ed21bf921def01e97326b314f2d1fa77651a945bd31bf513095f8ac7658c9ddd'
REV = '010e4562bb025ea15ea73c7a1f9231037b237ad2'
BASE = f'https://huggingface.co/datasets/jinmang2/cert_insider_threat/resolve/{REV}/r4.2/'
TABLES = {
    'logon': (58514706, 'a770601339829d544535b3cb08b2f2020a1feaa81bd88cdbfc2d452444f12a13'),
    'device': (28982749, '39925627f0219c77dbb39e5a416715298ef47c2fd25322aa44c66cb128d7291d'),
}
PATTERN = '%m/%d/%Y %H:%M:%S'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def reference():
    with urlopen(ANSWERS, timeout=40) as response:
        raw = response.read(1254679)
    require(len(raw) == 1254678 and sha256(raw).hexdigest() == ANSWER_SHA, 'official answer archive changed')
    with tarfile.open(fileobj=BytesIO(raw), mode='r:bz2') as z:
        master = csv.DictReader(StringIO(z.extractfile('answers/insiders.csv').read().decode()))
        case = next(row for row in master if row['dataset'] == '4.2')
        # Select one incident in the published file order, independently of its measurements.
        candidates = [m for m in z.getmembers() if m.isfile() and m.name.endswith('/' + case['details'])]
        require(len(candidates) == 1, 'ambiguous incident detail reference')
        detail = list(csv.reader(StringIO(z.extractfile(candidates[0]).read().decode())))
    pairs = {(r[3], r[4]) for r in detail}
    require(len(pairs) == 1 and case['user'] == detail[0][3], 'example no longer has one actor/host scope')
    require(case['start'] == detail[0][2] and case['end'] == detail[-1][2], 'incident time bounds changed')
    return detail, pairs.pop()


def load_table(kind, scope, annotations):
    expected_size, expected_hash = TABLES[kind]
    h, length = sha256(), 0
    with urlopen(BASE + kind + '.csv?download=true', timeout=60) as response:
        def lines():
            nonlocal length
            for line in response:
                length += len(line)
                require(length <= expected_size, 'table size bound exceeded')
                h.update(line)
                yield line.decode('utf-8')
        reader = csv.reader(lines())
        require(next(reader) == ['id', 'date', 'user', 'pc', 'activity'], 'unexpected source schema')
        selected, duplicates, hits = [], set(), {}
        for row in reader:
            require(len(row) == 5, 'unexpected operational row')
            key, stamp, user, pc, action = row
            if key in annotations:
                if key in hits:
                    duplicates.add(key)
                hits[key] = row
            if (user, pc) == scope:
                selected.append((datetime.strptime(stamp, PATTERN), action, key))
    require(length == expected_size and h.hexdigest() == expected_hash, 'operational table differs')
    require(not duplicates and hits == annotations, 'annotated key not a unique exact source row')
    return selected


def complete_pairs(events, open_name, close_name):
    active, pairs = None, []
    for when, group in sorted(events.items()):
        # Both repeated starts and tied timestamps invalidate that potential interval.
        if len(group) != 1:
            active = None
            continue
        verb, key = group[0]
        if verb == open_name:
            active = (when, key) if active is None else False
        elif verb == close_name:
            if active and active[0] < when:
                pairs.append((active[0], when, active[1], key))
            active = None
        else:
            raise ValueError('unsupported event type')
    return pairs


def audit():
    notes, scope = reference()
    intervals, exact = {}, {}
    for kind, (a, b) in {'logon': ('Logon', 'Logoff'), 'device': ('Connect', 'Disconnect')}.items():
        annotations = {r[1]: r[1:] for r in notes if r[0] == kind}
        require(len(annotations) == sum(r[0] == kind for r in notes), 'duplicate annotated key')
        events = {}
        for when, action, key in load_table(kind, scope, annotations):
            events.setdefault(when, []).append((action, key))
        recovered = complete_pairs(events, a, b)
        intervals[kind] = [p for p in recovered if p[2] in annotations and p[3] in annotations]
        exact[kind] = len(annotations)
    describe = []
    for start, end, _, _ in intervals['device']:
        containing = [(begin, stop) for begin, stop, _, _ in intervals['logon'] if begin <= start < end <= stop]
        describe.append({'device_interval_seconds': int((end-start).total_seconds()),
                         'containing_annotated_sessions': len(containing),
                         'session_seconds': int((containing[0][1]-containing[0][0]).total_seconds())
                         if len(containing) == 1 else None})
    return {'schema': 'Lab02-CERT-incident-observable-link/1', 'release': '4.2',
            'case_selection': 'first release 4.2 row in official master answer file',
            'official_answer_sha256': ANSWER_SHA, 'mirror_revision': REV,
            'operational_sha256': {k: v[1] for k, v in TABLES.items()}, 'incident_count': 1,
            'reference_observables_total': len(notes), 'exact_operational_row_matches_by_kind': exact,
            'other_reference_observables_not_scored': sum(r[0] not in TABLES for r in notes),
            'fully_annotated_logon_intervals': len(intervals['logon']),
            'fully_annotated_device_intervals': len(intervals['device']), 'intervals': describe,
            'independent_individual_q0_q5_scored_ticks': 0, 'phase_accuracy': None}


if __name__ == '__main__':
    result = audit()
    path = HERE / 'result.json'
    if path.exists():
        require(result == json.loads(path.read_bytes()), 'published aggregate differs')
    else:
        with path.open('x', encoding='utf-8', newline='\n') as out:
            out.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n')
    print(json.dumps(result, allow_nan=False))
