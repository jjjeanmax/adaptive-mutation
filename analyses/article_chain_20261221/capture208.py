"""Freeze case predictions on previously unseen organizations. No target labels."""
import csv
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(LAB), str(HERE / 'outside_outcomes' / 'soc65')]
from guide import check, stamp_of, BP, TP, FP
from phase_case_transfer import Reference, strict, project, BOTH

TEST = 'fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3'
SEALED = HERE / 'sealed208.json'
COLUMNS = ('OrgId', 'IncidentId', 'Timestamp', 'Category', 'DetectorId',
           'AlertTitle', 'MitreTechniques', 'EntityType', 'EvidenceRole')
VIEWS = ('full', 'reduced')
SHAPES = ('pooled', 'balanced', 'robust', 'supported')


def pin(path):
    with path.open('rb') as f:
        return file_digest(f, 'sha256').hexdigest()


def sources():
    files = (HERE / 'PLAN208.md', Path(__file__), LAB / 'phase_case_transfer.py',
             LAB / 'phase_case_context.py', HERE / 'outside_outcomes' / 'soc65' / 'guide.py')
    return {p.name: sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest() for p in files}


def signals(path, *, training):
    # The target reader never selects grade, action or outcome columns.
    with path.open(encoding='utf-8-sig', newline='') as f:
        r = csv.reader(f, strict=True)
        header = next(r)
        check(len(header) == len(set(header)), 'duplicate column')
        cols = tuple(header.index(k) for k in COLUMNS)
        grade = header.index('IncidentGrade') if training else None
        for row in r:
            check(len(row) == len(header), 'invalid row')
            org, case, stamp, *fields = (row[j] for j in cols)
            check(org.isdecimal() and case.isdecimal(), 'missing case')
            yield (int(org), int(case)), stamp, tuple(fields), row[grade] if training else None


def batch(lines, exclude):
    """Intern signatures and bound timestamp cache. One complete minimum per case."""
    orgs = set()
    seen = set()
    events = {}
    grades = {}
    invalid = set()
    counts = Counter()
    cache, times = {}, {}
    for key, stamp, fields, label in lines:
        counts['rows'] += 1
        orgs.add(key[0])
        seen.add(key)
        if key[0] in exclude:
            counts['overlap_rows'] += 1
            continue
        if label is not None and grades.setdefault(key, label) != label:
            grades[key] = 'conflict'
        if not stamp:
            invalid.add(key)
            continue
        if stamp not in times:
            if len(times) > 200000:
                times.clear()
            times[stamp] = stamp_of(stamp)
        at = times[stamp]
        if key not in events or at < events[key][0]:
            events[key] = at, set()
        if at == events[key][0]:
            events[key][1].add(cache.setdefault(fields, fields))
    for k in invalid:
        events.pop(k, None)
    packed = {}
    for k, (t, values) in events.items():
        desc = tuple(sorted(values))
        events[k] = t, packed.setdefault(desc, desc)
    counts.update(organizations=len(orgs), cases=len(seen),
                  overlap_organizations=len(orgs & exclude), missing_time=len(invalid),
                  eligible_organizations=len(orgs - exclude), eligible=len(events))
    return orgs, seen, events, grades, counts


def fit(source):
    check(pin(source) == TEST, 'unexpected reference')
    orgs, keys, data, labels, counts = batch(signals(source, training=True), set())
    check(counts['rows'] == 4147992 and len(data) == len(keys) == 303220
          and len(orgs) == 4400 and pin(source) == TEST, 'reference coverage')
    check(Counter(labels.values()) == {TP:62540, BP:148215, FP:92465}, 'reference labels')
    reference = Reference((k[0], row[1], labels[k] == TP)
                          for k, row in data.items() if labels[k] in (TP, BP))
    return orgs, keys, counts, reference


def forecast(model, sig):
    records = []
    for reduced in (False, True):
        pred = model.estimate(sig, reduced=reduced)
        masks = model.evaluate(sig, reduced=reduced)
        check(masks[2] | masks[1] == masks[2], 'deletion narrowed a consensus')
        records.append((pred.sources, pred.pooled, pred.balanced, masks))
    return tuple(records)


def freeze(source, target):
    code = sources()
    check(target.stat().st_size == 2425409087, 'unexpected target size')
    digest = pin(target)
    orgs, old_keys, control, model = fit(source)
    raw, keys, rows, unused, status = batch(signals(target, training=False), orgs)
    check(not unused and pin(target) == digest, 'input changed')
    status['overlap_cases'] = len(old_keys & keys)
    status['excluded_cases_in_known_orgs'] = sum(k[0] in orgs for k in keys)
    check(status['eligible'] + status['excluded_cases_in_known_orgs'] +
          status['missing_time'] == status['cases'], 'case coverage')
    check(not orgs.intersection(k[0] for k in rows), 'organization overlap')
    del keys, old_keys
    lock, cache = sha256(), {}
    coverage = {name:Counter() for name in VIEWS}
    for key in sorted(rows):
        t, sig = rows[key]
        if sig not in cache:
            pred = forecast(model, sig)
            encoded = json.dumps([sig, pred], default=str, separators=(',', ':')).encode()
            cache[sig] = pred, sha256(encoded).digest()
        pred, entry = cache[sig]
        lock.update(('%d:%d:%d:' % (*key, t)).encode())
        lock.update(entry)
        for name, result in zip(VIEWS, pred, strict=True):
            coverage[name]['unseen' if not result[0] else
                           'one' if result[0] == 1 else 'several'] += 1
    check(sources() == code, 'script changed')
    doc = dict(code=code, test_sha256=TEST, train_sha256=digest, reference=control,
               holdout=status, descriptors=len(cache), forecasts_sha256=lock.hexdigest(),
               support=coverage)
    return doc, rows, {k: v[0] for k,v in cache.items()}, model.overall.pooled


def save(path, doc, *, create):
    text = json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + '\n'
    if create:
        with path.open('x', encoding='utf-8', newline='\n') as f:
            f.write(text)
    check(path.read_text(encoding='utf-8') == text, 'result changed')
    print(path.name, sha256(text.encode()).hexdigest(), flush=True)


if __name__ == '__main__':
    check(sys.argv[3:] in ([], ['--freeze']), 'usage: Test Train [--freeze]')
    doc, *_ = freeze(Path(sys.argv[1]), Path(sys.argv[2]))
    save(SEALED, doc, create=bool(sys.argv[3:]))
    print(doc['holdout'], doc['support'])
