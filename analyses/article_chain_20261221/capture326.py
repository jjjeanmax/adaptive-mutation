"""Cross-tenant reference without any target verdict. Publish only aggregate digests."""
from collections import Counter, defaultdict
from datetime import date
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture319 as old
import capture217b as ref
from capture217b import check
from phase_case_peer_history import PeerHistory, VARIANTS

SEAL = HERE/'sealed326.json'
NAMES = tuple(f'd{d}/{v}' for d in (1, 7) for v in VARIANTS)
LOCAL = 'peer326.jsonl.gz'
EPOCH = date(1970,1,1).toordinal()*ref.DAY
TOKENS = (('ip', 'IpAddress', ('Ip',)), ('url', 'Url', ('Url',)),
          ('file', 'Sha256', ('File','Process')))


def pins():
    paths = [HERE/name for name in ('PLAN326.md','capture326.py','score326.py','verify326.py',
                                     'sealed319.json','score319.json','score208.json','score217b.py')]
    paths += [ref.LAB/'phase_case_peer_history.py', ref.LAB/'tests/test_phase_case_peer_history.py']
    past = json.loads(old.SEAL.read_bytes())
    check(old.code() == past['code'], '319 source')
    return old.code() | {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                         for f in paths}


def load_signals(db, path, split):
    """Project before processing. Do not select grades, actions or final verdicts."""
    ref.pin(path, split)
    columns = ','.join(ref.FIELDS)
    db.execute(f"""CREATE OR REPLACE TEMP TABLE raw AS
        SELECT OrgId::INT AS org, IncidentId::BIGINT AS incident,
               epoch_us("Timestamp"::TIMESTAMPTZ) + {EPOCH}::BIGINT AS at_us,
               {columns}, IpAddress, Url, Sha256
          FROM read_csv(?, header=true, all_varchar=true, sample_size=1024)
    """, [str(path)])
    n, m = db.execute("SELECT COUNT(*), COUNT(at_us) FROM raw").fetchone()
    check(n == m == (4147992 if split == 'test' else 9516837), 'coverage')
    ref.pin(path, split)


def unavailable(db):
    result = set()
    for channel, field, types in TOKENS:
        tenant_types = ','.join("'"+kind+"'" for kind in types)
        # Blob rows can carry legitimate URL and hash tokens. Never use them
        # as non-applicable rows to infer a missing-value code.
        for value, in db.execute(f"""
            SELECT {field} FROM raw
            WHERE EntityType NOT IN ({tenant_types}, 'Blob') AND {field} IS NOT NULL
            GROUP BY {field} HAVING COUNT(DISTINCT org) >= 2
        """).fetchall():
            result.add((channel, value))
    return result


def gather(source, target, folder):
    try:
        import duckdb
    except ModuleNotFoundError:
        sys.path.insert(0,str(HERE.parents[2]/'.mole302'/'lib'))
        import duckdb
    points, lookup, lock = old.load(folder)
    del lookup
    check(lock == json.loads(old.SEAL.read_bytes())['anchors'], 'wrong 319 source')
    idx = {p[0]:i for i,p in enumerate(points)}
    check(len(points) == len(idx), 'duplicate point')
    typed = defaultdict(set)
    inventory = {}
    db = duckdb.connect(config={'threads':4, 'memory_limit':'2200MB',
                                'preserve_insertion_order':False,
                                'temp_directory':str(folder/'scratch')})
    try:
        load_signals(db, source, 'test')
        fillers = unavailable(db)
        inventory['fillers'] = Counter(k for k,_ in fillers)
        db.execute("CREATE TEMP TABLE known AS SELECT DISTINCT org FROM raw")
        check(db.execute('SELECT COUNT(*) FROM known').fetchone()[0] == 4400, 'train orgs')
        for part in ('test','train'):
            if part == 'train':
                load_signals(db, target, part)
                # Reconstruct the previously held-out organizations from the raw
                # reference including FP. A missing BP/TP history does not suffice.
                new = {}
                for org, incident, stamp, *fields in db.execute(f"""
                    SELECT org,incident,at_us,{','.join(ref.FIELDS)}
                    FROM raw ANTI JOIN known USING(org)
                    QUALIFY at_us = min(at_us) OVER (PARTITION BY org,incident)
                """).fetchall():
                    group = new.setdefault((org,incident),(stamp,set()))
                    check(group[0] == stamp, 'cohort start')
                    group[1].add(tuple(x or '' for x in fields))
                check(len(new) == 7230 and len({k[0] for k in new})==1715, 'holdout')
                for k, (start, sig) in sorted(new.items()):
                    check(k not in idx, 'target reuse')
                    idx[k] = len(points)
                    points.append((k, None, start, None, tuple(sorted(sig)), ()))
            # The first mark for selected reference and matched target cases is
            # already pinned in 319. No lookup by an alert's final case grade.
            cursor = db.execute("""SELECT org,incident,at_us,EntityType,
                    CASE EntityType WHEN 'Ip' THEN IpAddress WHEN 'Url' THEN Url ELSE Sha256 END
                FROM raw WHERE EntityType IN ('Ip','Url','File','Process')""")
            kinds = {kind:tag for tag,_,types in TOKENS for kind in types}
            while rows := cursor.fetchmany(20000):
                for org, incident, at, kind, value in rows:
                    j = idx.get((org,incident))
                    if j is None or (j < old.NREF) != (part=='test') or at != points[j][2]:
                        continue
                    atom = kinds[kind],value
                    if value and value.strip() and atom not in fillers:
                        typed[j].add(atom)
            print('Input checked', part, len(typed), flush=True)
    finally:
        db.close()
    tokens = [tuple(sorted(typed.get(j, ()))) for j in range(len(points))]
    inventory['by_field'] = {}
    for group, left, right in [('reference',0,old.NREF),('paired',old.NREF,old.NREF+244156),
                               ('new',old.NREF+244156,len(tokens))]:
        inventory['by_field'][group] = Counter(name for v in tokens[left:right]
                                               for name in {t[0] for t in v})
    return points, tokens, inventory


def predict(points, tokens, days):
    learn = sorted(range(old.NREF), key=lambda j:points[j][3])
    order = sorted(range(old.NREF,len(points)), key=lambda j:points[j][2])
    series = [None]*len(order)
    history = PeerHistory()
    offset = 0
    for i in order:
        (org,_), label, start, end, sig, _ = points[i]
        check(label is None and end is None, 'future target field')
        while offset < len(learn):
            j = learn[offset]
            (member,_), y, _, at, other, _ = points[j]
            ready = at + days*ref.DAY
            if ready >= start:
                break
            history.add(member, other, tokens[j], y, ready)
            offset += 1
        series[i-old.NREF] = history.forecast(org, sig, tokens[i], start)
    return series


def freeze(source, target, folder):
    signature = pins()
    points, tokens, inputs = gather(source, target, folder)
    left, right = (predict(points,tokens,days) for days in (1,7))
    dest = folder/LOCAL
    digest = sha256()
    with gzip.open(dest, 'xb', compresslevel=1) as f:
        for record, a, b in zip(points[old.NREF:], left, right, strict=True):
            block = (json.dumps([record[0], a+b], separators=(',',':'))+'\n').encode()
            digest.update(block)
            f.write(block)
    check(signature == pins() and len(left) == 251386, 'input changed')
    return dict(pins=signature, inputs=inputs, forecast=digest.hexdigest(),
                n=len(left), variants=list(NAMES), phase_labels=None, measured_delivery=None)


def predictions(folder):
    seal = json.loads(SEAL.read_bytes())
    check(pins()==seal['pins'] and list(NAMES)==seal['variants'], 'different sources')
    digest = sha256()
    with gzip.open(folder/LOCAL,'rb') as f:
        for i, block in enumerate(f, 1):
            digest.update(block)
            yield json.loads(block)
    check(i==seal['n']==251386 and digest.hexdigest()==seal['forecast'], 'forecast log')


if __name__ == '__main__':
    check(sys.argv[4:] in ([],['--write']), 'GUIDE_Test.csv GUIDE_Train.csv WORK [--write]')
    ref.save(SEAL,freeze(*map(Path,sys.argv[1:4])),len(sys.argv)==5)
