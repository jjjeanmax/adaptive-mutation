"""Independent, local-only GUIDE v2 Test recount, no identifiers in output.

Unit: one organization and incident. A signature is the set of six-field
tuples at the earliest timestamp. A typed object seen at the same time,
in another organization or only in later rows cannot supply history.
FP incidents contribute observations, never a TP/BP denominator. Grades
are consulted only after constructing the history features. Pair counts
sum min(TP, BP) within each organization and exact signature, then within
the same keys plus the four-way category. These are sample collisions,
not error counts from a fitted classifier or independently timed phases.
"""

import argparse
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
from datetime import datetime
import hashlib
from itertools import groupby
import json
from operator import attrgetter, itemgetter
from pathlib import Path


PIN = 'fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3'
REPORT = Path(__file__).with_suffix('.json')
FIELDS = ('Category','DetectorId','AlertTitle','MitreTechniques','EntityType','EvidenceRole')
OBJECTS = {'User':'AccountObjectId', 'Machine':'DeviceId',
           'MailMessage':'NetworkMessageId', 'File':'Sha256'}
SPLIT = ('fit','fit','fit','control','test')
LABEL = {'TruePositive':'tp','BenignPositive':'bp','FalsePositive':'fp'}


def require(ok):
    if not ok:
        raise ValueError('Aggregate verification failed')


@dataclass(slots=True)
class Case:
    first: datetime
    signature: set
    objects: set
    grade: str


def collect(lines):
    """Keep only ties for the first stamp, updating the filler filter on ALL fit rows."""
    source = csv.reader(lines, strict=True)
    names = next(source)
    require(len(names)==len(set(names)))
    extract = itemgetter(*(names.index(k) for k in
                           ('OrgId','IncidentId','Timestamp','IncidentGrade','AlertId')))
    fields = itemgetter(*(names.index(k) for k in FIELDS))
    indices = {k:names.index(f) for k,f in OBJECTS.items()}
    cases = defaultdict(dict)
    first_org, excluded, codes = {}, set(), {}
    n = 0
    for row in source:
        n += 1
        require(len(row)==len(names))
        org, incident, stamp, grade, alert = extract(row)
        parts = fields(row)
        require(org.isdecimal() and incident.isdecimal() and alert.isdecimal()
                and parts[1].isdecimal() and grade in LABEL and stamp.endswith('Z')
                and len(stamp)<=27)
        org, incident = int(org), int(incident)
        entity = parts[4]
        if org%5<3:
            for kind,index in indices.items():
                if kind!=entity and row[index]:
                    value = kind,row[index]
                    if first_org.setdefault(value, org)!=org:
                        excluded.add(value)
        when = datetime.fromisoformat(stamp[:-1]+'+00:00')
        incidents = cases[org]
        case = incidents.get(incident)
        if case is not None:
            require(case.grade==grade)
            if case.first<when:
                continue
        if case is None or when<case.first:
            case = incidents[incident] = Case(when,set(),set(),grade)
        case.signature.add(codes.setdefault(parts,len(codes)))
        if entity in indices:
            field = row[indices[entity]]
            if field.strip():
                case.objects.add((entity,field))
    return cases, excluded, n


def classify(objects, signature, history):
    if not objects:
        return 0
    repeated = False
    for obj in objects:
        if obj in history:
            # None records multiple distinct prior signatures, hence at
            # least one differs no matter what the current signature is.
            if history[obj]!=signature:
                return 3
            repeated = True
    return 2 if repeated else 1


def observe(cases, excluded):
    """Call separately per organization. Publish a whole batch before committing it."""
    history = {}
    stamp = attrgetter('first')
    for _,simultaneous in groupby(sorted(cases,key=stamp),stamp):
        batch = [(frozenset(c.signature), c.objects-excluded, c.grade) for c in simultaneous]
        for signature,objects,grade in batch:
            yield signature, classify(objects,signature,history), grade
        for signature,objects,_ in batch:
            for obj in objects:
                if history.setdefault(obj,signature)!=signature:
                    history[obj] = None


def summary(cases, excluded):
    pairs = {k:Counter() for k in ('fit','control','test','all')}
    counts = {k:{name:[0]*4 for name in ('tp','bp','fp')} for k in pairs}
    for org,records in cases.items():
        subset = SPLIT[org%5]
        before,after = defaultdict(Counter),defaultdict(Counter)
        for signature,k,grade in observe(records.values(),excluded):
            label = LABEL[grade]
            for group in (subset,'all'):
                counts[group][label][k] += 1
            if label!='fp':
                before[signature][label] += 1
                after[signature,k][label] += 1
        totals = {kind:sum(min(c['tp'],c['bp']) for c in table.values())
                  for kind,table in (('before',before),('after',after))}
        require(totals['after']<=totals['before'])
        for group in (subset,'all'):
            pairs[group].update(totals)
    return {k:dict(pairs=dict(pairs[k]), categories=counts[k]) for k in pairs}


def audit(path):
    def pin():
        require(path.stat().st_size==1087963831)
        with path.open('rb') as raw:
            require(hashlib.file_digest(raw,'sha256').hexdigest()==PIN)
    pin()
    with path.open('r',encoding='utf-8-sig',newline='') as stream:
        cases, excluded, n = collect(stream)
    pin()
    size = sum(map(len,cases.values()))
    require(n==4147992 and size==303220 and len(cases)==4400)
    groups = summary(cases,excluded)
    all_cases = groups['all']
    require(all_cases['pairs']['before']==3671)
    require({k:sum(v) for k,v in all_cases['categories'].items()}==
            {'tp':62540,'bp':148215,'fp':92465})
    return dict(sha256=PIN,rows=n,cases=size,organizations=len(cases),groups=groups,
                excluded_alias_counts=dict(Counter(k for k,_ in excluded)))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    out = audit(args.csv)
    if args.write:
        with REPORT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(out,f,indent=2,sort_keys=True)
            f.write('\n')
    require(out==json.loads(REPORT.read_bytes()))
    print(json.dumps(out,sort_keys=True))
