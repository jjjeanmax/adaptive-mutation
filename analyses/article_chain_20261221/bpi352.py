"""Passive prefix replay, BPI 2017, no source rows or identifiers in output."""
from collections import Counter, defaultdict
from datetime import datetime
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from bpid349 import KINDS, a, SENT, check
from bpi349 import SOURCE, PIN
from phase_request_work_interval import link, Activity, Author

ROOT = Path('G:/dissertation/Lab02/series352')
FILE = ROOT/'work.z'
SEAL = HERE/'seal352.json'
METHODS = ('D','author','W','boundary','first','last','hidden','gap')


def applications():
    check(SOURCE.resolve(strict=True).drive.upper()=='G:' and SOURCE.stat().st_size==29658747)
    check(sha256(SOURCE.read_bytes()).hexdigest()==PIN)
    with gzip.open(SOURCE) as f:
        for _, tag in ET.iterparse(f, events=('end',)):
            if tag.tag.rsplit('}',1)[-1]!='trace':
                continue
            events = []
            n = 0
            for event in tag:
                if event.tag.rsplit('}',1)[-1]!='event':
                    continue
                n += 1
                obj = {a.attrib['key']: a.attrib['value'] for a in event
                       if a.attrib.get('key') in ('concept:name', 'time:timestamp',
                           'org:resource', 'OfferID', 'EventID', 'lifecycle:transition')}
                op = obj['concept:name']
                if not op.startswith(('W_', 'O_')):
                    continue
                at = datetime.fromisoformat(obj['time:timestamp'].replace('Z', '+00:00'))
                check(at.utcoffset() is not None)
                who = obj['org:resource'].encode()
                kind = obj['lifecycle:transition'].lower()
                if op.startswith('O_'):
                    check(kind=='complete' and op in KINDS)
                    key = obj['EventID' if op=='O_Create Offer' else 'OfferID'].encode()
                else:
                    key = None
                events.append((at,op,who,key,kind))
            tag.clear()
            yield n, sorted(events, key=lambda x:x[0])


def forecasts(prefix, who):
    scope = b'case'
    order = {t:j for j,t in enumerate(sorted(set(x[0] for x in prefix)))}
    facts, authors, work = [], [], []
    for t,op,u,key,k in prefix:
        rank = order[t]
        if op.startswith('W_'):
            work.append(Activity(scope,u,op.encode(),k in ('start','resume'),rank,rank))
        else:
            f = a.Fact(scope,key,KINDS[op],rank,rank)
            facts.append(f)
            if f.kind==a.BACKUP:
                authors.append(Author(f,u))
    t = max((x.occurred for x in work if x.worker==who), default=-1)
    reduced = [x for x in work if x.worker!=who or x.occurred!=t]

    def project(facts, work, complete=True):
        return link(facts, authors, work, scope, who, len(order), complete=True,
                    one_shot=True, returned=True, closed=True, work_complete=complete)

    def send(facts, lost):
        x = project(facts, work)
        first = x.strict.unique()
        weakened = project(facts, reduced).active
        gap = project(facts, reduced, False).active
        check(gap==first)
        seed = [first, *x[1:], weakened, gap]
        check(len(seed)==len(METHODS))
        check(all(k is None or k in x.strict.versions for k in seed))
        # The target's own reference is absent. Local digests are
        # used solely to join against a separate pass of the log.
        return [lost, seed]

    yield send(facts, False)
    for j,f in enumerate(facts):
        if f.kind==a.SENT:
            yield send(facts[:j]+facts[j+1:],True)


def rows(score=False):
    traces = events = sends = matched = 0
    for i,(n,seq) in enumerate(applications()):
        traces += 1
        events += n
        previous = None
        for t,op,who,ref,_ in seq:
            if op not in SENT:
                continue
            same = previous==(op,who)
            previous = op,who
            sends += 1
            matched += same
            if score:
                yield t,same,sha256(ref).hexdigest()
            else:
                history = [v for v in seq if v[0]<t]
                predictions = forecasts(history, who)
                result = [next(predictions)]
                if same:
                    result.extend(predictions)
                yield [[lost, [sha256(v).hexdigest() if v else None for v in row]]
                       for lost,row in result]
        if i%100==0:
            time.sleep(.025)
    check((traces,events,sends,matched)==(31509,1202267,41733,4065))


def pins():
    import phase_request_work_interval as w
    return {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
            for f in (HERE/'PLAN352.md', Path(__file__), Path(w.__file__), Path(a.__file__),
                      HERE/'bpid349.py', HERE/'bpi349.py', HERE/'score352.py')}


def capture(write):
    import zlib
    check(ROOT.resolve(strict=True).drive.upper()=='G:')
    pin = pins()
    raw = zlib.compress(json.dumps(list(rows()), separators=(',',':')).encode())
    check(pins()==pin)
    summary = (json.dumps(dict(files=pin, sha256=sha256(raw).hexdigest(),
                               source=PIN), sort_keys=True, indent=2)+'\n').encode()
    if write:
        check(not SEAL.exists() and not FILE.exists())
        with FILE.open('xb') as f:
            f.write(raw)
        with SEAL.open('xb') as f:
            f.write(summary)
    check(raw==FILE.read_bytes() and SEAL.read_bytes()==summary)
    print(sha256(raw).hexdigest())


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    capture(bool(sys.argv[1:]))
