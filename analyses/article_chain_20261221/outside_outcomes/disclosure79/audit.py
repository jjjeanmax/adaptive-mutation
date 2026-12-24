"""Count public incident report fields offline. Never output identifiers or text."""
from collections import Counter
import csv
from datetime import date
from hashlib import sha256
import io
import json
from pathlib import Path
import sys
import zipfile

REV = '2c5d47e91c646725835bc9f7bec5b810627561ad'
WA_DIGEST = 'e11c0342b1582dc63fede28609795f4704dc59cd3af6feffe16aad33fef3f8b0'
VERIS_DIGEST = '2a5a68c120b87c8cf90ecb248d80cc8bf8359e65335bbcc19f40d65779340d3a'
MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()


def day(text):
    if not text:
        return None
    y, m, d, clock, am = text.split()
    if (clock, am) != ('12:00:00', 'AM'):
        raise ValueError('revisit time resolution')
    return date(int(y), MONTHS.index(m) + 1, int(d))


def window(start, aware, end):
    """Only an interior day distinguishes ongoing from same-day uncertainty."""
    if None in (start, aware, end):
        return 'missing'
    if end < start:
        return 'inverted'
    if aware < start:
        return 'before_start'
    if end < aware:
        return 'already_ended'
    if end == aware:
        return 'end_day'
    if start == aware:
        return 'start_day'
    return 'interior'


def notices(rows):
    if not rows or len({r['Id'] for r in rows if r['Id'].strip()}) != len(rows):
        raise ValueError('nonunique notification or missing id')
    counts, progress, zero = Counter(), Counter(), Counter()
    for r in rows:
        if r['DataBreachCause'] != 'Cyberattack':
            continue
        a, t, b = map(day, (r['DateStart'], r['DateAware'], r['DateEnd']))
        status = window(a, t, b)
        counts[status] += 1
        progress[status, r['DiscoveredInProgress']] += 1
        if r['DaysToContainBreach'] == '0':
            key = ('missing' if b is None or t is None else 'ended_before' if b < t
                   else 'ended_same_date' if b == t else 'ended_later')
            zero[key] += 1
    return dict(notices=len(rows), cyberattack=sum(counts.values()), window=counts,
                days_to_contain_zero=zero,
                reported_in_progress={k + '/' + v:n for (k,v),n in progress.items()})


def veris(archive):
    if archive.comment != REV.encode():
        raise ValueError('unexpected revision')
    ids, masters, counts, fields = Counter(), Counter(), Counter(), Counter()
    digests = []
    for path in sorted(archive.namelist()):
        if not (path.startswith('VCDB-' + REV + '/data/json/validated/') and path.endswith('.json')):
            continue
        raw = archive.read(path)
        digests.append(sha256(raw).digest())
        row = json.loads(raw)
        ids[row['incident_id']] += 1
        masters[row['plus']['master_id']] += 1
        chain = row['plus'].get('event_chain', [])
        confirmed = row['security_incident'] == 'Confirmed'
        disclosure = row['attribute'].get('confidentiality', {}).get('data_disclosure')
        counts.update(files=1, references=int(bool(row.get('reference', '').strip())),
                      confirmed=int(confirmed), confirmed_disclosed=int(confirmed and disclosure == 'Yes'),
                      confirmed_no_disclosure=int(confirmed and disclosure == 'No'),
                      incident_time_field=int('time' in row['timeline']['incident']),
                      nonempty_chains=int(bool(chain)), chain_steps=len(chain))
        for step in chain:
            if not all(isinstance(v, str) for v in step.values()):
                raise ValueError('unexpected nested event')
            fields.update(step.keys())
    if not digests or not all(ids) or not all(masters):
        raise ValueError('missing data')
    return dict(counts, incident_ids=len(ids), repeated_ids=sum(n>1 for n in ids.values()),
                master_ids=len(masters), chain_keys=fields,
                member_digest=sha256(b''.join(digests)).hexdigest())


def report(wa, vcdb):
    raw = Path(wa).read_bytes()
    with zipfile.ZipFile(vcdb) as z:
        records = veris(z)
    return dict(washington=notices(list(csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))))),
                veris=records, wa_sha256=sha256(raw).hexdigest(),
                vcdb_sha256=sha256(Path(vcdb).read_bytes()).hexdigest())


if __name__ == '__main__':
    data = report(*sys.argv[1:])
    print(json.dumps(data, sort_keys=True, indent=2))
    if (data['wa_sha256'], data['vcdb_sha256']) != (WA_DIGEST, VERIS_DIGEST):
        sys.exit('Different snapshot or ZIP packaging. Recheck source hashes before comparing totals.')
