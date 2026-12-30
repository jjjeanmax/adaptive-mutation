"""Repeated worker names in Alibaba PAI. Local, passive, aggregate only.

python -I -B bind341.py [--write]
"""
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit_external240 import FILES, sec, table
ROOT = Path('G:/dissertation/Lab02/archive-20261229/evidence/ali-240')
OUT = HERE / 'bind341.json'


def check(ok):
    if not ok:
        raise ValueError('inconsistent source')


def repeated():
    # One in-memory byte buffer. Keep offsets of the first row with a nonempty key.
    stem = 'pai_instance_table'
    path = ROOT/(stem+'.tar.gz')
    with path.open('rb') as f:
        check(hashlib.file_digest(f,'sha256').hexdigest()==FILES['instance'][0])
    with tarfile.open(path,'r:gz') as archive:
        item = archive.next()
        check(item.name==stem+'.csv' and item.isfile())
        with archive.extractfile(item) as raw:
            data = raw.read()
    check(data.endswith(b'\n') and b'"' not in data)
    offsets, groups = {}, {}
    pos = n = missing = 0
    while pos < len(data):
        end = data.index(b'\n', pos)
        row = data[pos:end]
        check(row.count(b',')==8)
        worker = row.split(b',',4)[3]
        n += 1
        if not worker:
            missing += 1
        else:
            original = offsets.setdefault(worker,pos)
            if original!=pos:
                if worker not in groups:
                    groups[worker] = [data[original:data.index(b'\n',original)]]
                groups[worker].append(row)
        pos = end+1
    earlier = json.loads((HERE/'audit_external240.json').read_bytes())['instances']
    check(n==earlier['rows'] and len(groups)==earlier['repeated_worker_keys_all'])
    result = dict(rows=n, empty_keys=missing, keys=len(offsets), repeated_keys=len(groups),
                  repeated_rows=sum(map(len,groups.values())))
    check(result['repeated_rows']-len(groups)==n-missing-len(offsets))
    return result, list(groups.values())


def parents(groups):
    jobs = {g[0]:None for rows in groups for g in rows}
    roles = {g[:2]:None for rows in groups for g in rows}
    for job,jid,_,_,start,end in table(ROOT,'job'):
        if job in jobs:
            check(jobs[job] is None)
            jobs[job] = jid,sec(start),sec(end)
    for job,role,_,_,start,end,*_ in table(ROOT,'task'):
        if (job,role) in roles:
            check(roles[job,role] is None)
            roles[job,role] = sec(start),sec(end)
    check(None not in jobs.values() and None not in roles.values())
    return jobs,roles


def count():
    totals,raw = repeated()
    groups = [[tuple(next(csv.reader([r.decode('utf8')]))) for r in rows] for rows in raw]
    del raw
    jobs, roles = parents(groups)
    totals.update(jobs=len(jobs),job_role_keys=len(roles))
    keys, starts, pairs, strict = Counter(), Counter(), Counter(), Counter()
    cross = Counter()
    combined = Counter()
    boundary = defaultdict(set)
    for rows in groups:
        check(len({r[3] for r in rows})==1 and len(set(rows))==len(rows))
        keys['multiple_jobs'] += len({r[0] for r in rows})>1
        keys['multiple_job_roles'] += len({r[:2] for r in rows})>1
        keys['multiple_col3'] += len({r[2] for r in rows})>1
        keys['multiple_machines'] += len({r[8] for r in rows})>1
        keys['missing_machine'] += any(not r[8] for r in rows)
        keys['exactly_two_rows'] += len(rows)==2
        sequence = []
        for r in rows:
            cross[r[3],r[2]] += 1
            jid,submit,finish = jobs[r[0]]
            check(jid==r[4])
            left,right = roles[r[:2]]
            at,end = sec(r[6]),sec(r[7])
            if at is None:
                starts['missing'] += 1
                continue
            starts['known'] += 1
            starts['job_precedes'] += submit is not None and submit<at
            starts['role_precedes'] += left is not None and left<at
            valid = (None not in (submit,left,end,right,finish) and
                     submit<=left<at<end<=right<=finish)
            starts['ordered_complete'] += valid
            sequence.append((at,end,valid,r))
        sequence.sort(key=lambda t:t[0])
        check(len({s[0] for s in sequence})==len(sequence))
        keys['one_start'] += len(sequence)==1
        keys['two_or_more_starts'] += len(sequence)>=2
        keys['all_starts'] += len(sequence)==len(rows)
        for (start,end,ok,r),(at,_,good,next_row) in zip(sequence,sequence[1:]):
            relation = ('missing_end' if end is None else 'overlap' if end>at
                        else 'same_second' if end==at else 'gap')
            pairs[relation] += 1
            pairs['n'] += 1
            pairs['changed_job_role'] += r[:2]!=next_row[:2]
            pairs['changed_col3'] += r[2]!=next_row[2]
            boundary[relation].add(r[3])
            if ok and good and len(sequence)==len(rows):
                strict['n'] += 1
                strict[relation] += 1
                strict['changed_job_role'] += r[:2]!=next_row[:2]
                strict['changed_col3'] += r[2]!=next_row[2]
    combined['distinct'] = len(cross)
    combined['repeated'] = sum(n>1 for n in cross.values())
    combined['rows_in_repeats'] = sum(n for n in cross.values() if n>1)
    combined['missing_col3'] = sum(n for (_,value),n in cross.items() if not value)
    combined['at_most_correct_per_row'] = len(cross)
    check(starts['known']+starts['missing']==totals['repeated_rows'])
    check(sum(len(rows)-1 for rows in groups)==totals['repeated_rows']-totals['repeated_keys'])
    return dict(sha256={k:v[0] for k,v in FILES.items()},totals=totals,keys=keys,worker_plus_col3=combined,
                starts=starts,neighbors=pairs,ordered_complete_neighbors=strict,
                keys_by_boundary={k:len(v) for k,v in boundary.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    value = json.dumps(count(),indent=2,sort_keys=True)+'\n'
    if sys.argv[1:]:
        OUT.write_text(value,encoding='utf-8',newline='\n')
    check(OUT.read_text(encoding='utf-8')==value)
    print(value)
