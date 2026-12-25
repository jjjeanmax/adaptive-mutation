"""Freeze approval pointers without loading any document view or phase labels."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from typing import NamedTuple
import gzip
import json
import sys
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_obligation_link import Obligations

PINS = {
    'PermitLog':'9e23befe5394c13caff4428c00a6cee08647b1749f270a78cd05d99f861c5a8b',
    'InternationalDeclarations':'b527c8d06255f4312c6ce8f36f7f4110243d84fd6ca48583cd9b80896c601494',
    'PrepaidTravelCost':'d2b0f458fe33b808d7134fd464c051364280e2a56c1ee2136419947f103f26f7',
}
KINDS = ('Declaration','Request For Payment')
METHODS = ('latest','prior','pool','lost','reported')
USE = 'Request Payment'


class Event(NamedTuple):
    at: int
    ref: str
    activity: str
    source: str
    role: str


def check(ok, why):
    if not ok:
        raise ValueError(why)


def read(folder, name):
    buf = (folder/(name+'.gz')).read_bytes()
    check(sha256(buf).hexdigest()==PINS[name],'unexpected archive')
    root = ET.fromstring(gzip.decompress(buf))
    for node in root.findall('{*}trace'):
        meta = {a.get('key'):a.get('value') for a in node if a.get('key')}
        rows = []
        for element in node.findall('{*}event'):
            fields = {a.get('key'):a.get('value') for a in element}
            check(len(fields)==len(element)==5,'event schema')
            dt = datetime.fromisoformat(fields['time:timestamp'])
            check(dt.tzinfo is not None and not dt.microsecond,'expected whole seconds')
            seconds = (dt-datetime(1970,1,1,tzinfo=timezone.utc))//timedelta(seconds=1)
            rows.append(Event(seconds,fields['id'],fields['concept:name'],
                              fields['org:resource'],fields['org:role']))
        yield meta,sorted(rows)


def granted(e, kind):
    return e.source=='STAFF MEMBER' and e.activity.startswith(kind+' FINAL_APPROVED by ')


def predict(scope, events):
    active = Obligations(scope)
    lost,reported = Obligations(scope),Obligations(scope)
    last = None
    dropped = False
    for at,group in groupby(events,lambda e:e.at):
        rows = list(group)
        grants = tuple(sorted(e.ref for e in rows if any(granted(e,k) for k in KINDS)))
        uses = tuple(e.ref for e in rows if e.activity==USE)
        if not grants and not uses:
            continue
        check(all(e.source=='SYSTEM' for e in rows if e.activity==USE),'non-system request')
        prior = active.before(scope,at)
        link = active.settle(scope,at,grants,uses,complete=True)
        gap = bool(grants) and not dropped
        dropped |= gap
        visible = grants[1:] if gap else grants
        a = lost.settle(scope,at,visible,uses,complete=True)
        b = reported.settle(scope,at,visible,uses,complete=not gap)
        for e in rows:
            if e.activity == USE:
                yield e,(last,prior.basis,link.basis,a.basis,b.basis),link.reason,len(uses)
        if grants:
            last = grants[0] if len(grants)==1 else None


def freeze(folder):
    digest = sha256()
    enrolled, decisions = set(),{}
    count = 0
    for meta,events in read(folder,'PermitLog'):
        scope = meta['id']
        check(scope and scope not in enrolled,'repeated scope')
        enrolled.add(scope)
        count += len(events)
        for e,answers,reason,n in predict(scope,events):
            check(e.ref and e.ref not in decisions,'repeated use')
            decisions[e.ref] = (scope,e,answers,reason,n)
            record = [scope,e.at,e.ref,list(answers),reason,n]
            digest.update(json.dumps(record,separators=(',',':')).encode('ascii')+b'\n')
    check((len(enrolled),count,len(decisions))==(7065,86581,7541),'missing traces or uses')
    summary = dict(source=PINS['PermitLog'],sessions=len(enrolled),events=count,
                   queries=len(decisions),methods=list(METHODS),sha256=digest.hexdigest())
    return summary,decisions


def record(name, value, write):
    path = HERE / name
    if write:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(value,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        check(value==json.loads(path.read_bytes()),'frozen result changed')


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    summary,_ = freeze(Path(sys.argv[1]))
    record('frozen129.json',summary,len(sys.argv)==3)
    print(summary)
