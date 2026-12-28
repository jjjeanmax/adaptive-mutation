"""Reference-only evaluation of sealed formal predictions."""
from collections import defaultdict, Counter
from itertools import product
from pathlib import Path
import json
import sys
from score263 import sha, key, check, HERE

LOCK = '49079a8d051c9dd34660cf18e35358b374c863e24863f0996657c0d6b930cbbb'
SOURCE = '0c8f6a12f2c983c128fa86cf05d5ae7834b2619475c9da233e100cae8c9f7396'
DEST = HERE/'score263b.json'


def shape(row):
    if 'authorization_model' in row:
        return 'relation',key([row['authorization_model'],row['request_kind'],row['request']])
    return 'cedar',key([row.get(k) for k in ('principal','action','resource','policies','schema')])


def size(row):
    return (len(row['stored_tuples']),len(row['contextual_tuples'])) if 'stored_tuples' in row else None


def samples(folder, file=HERE/'forecasts263b.json', lock=LOCK):
    evidence = file.read_bytes().replace(b'\r\n',b'\n')
    check(sha(evidence)==lock)
    saved = json.loads(evidence)
    raw = (folder/'test.jsonl').read_bytes()
    check(sha(raw)==SOURCE)
    results = dict(saved['rows'])
    check(len(results)==len(saved['rows'])==1215)
    groups = defaultdict(list)
    for line in raw.splitlines():
        case = json.loads(line)
        if case['track']!='native':
            continue
        token = sha(case['input'].encode())
        check(token==case['input_sha256'] and token in results)
        obj = json.loads(case['input'])
        track,scope = shape(obj)
        target = {'ALLOW':'present','BLOCK':'absent'}[case['label']]
        values = dict(zip(saved['arms'],results.pop(token),strict=True))
        check(set(values.values()) <= {'present','absent','unknown'})
        groups[case['group_id']].append((token,track,scope,size(obj),target,values))
    check(not results)
    return groups,saved['arms']


def compare(groups,arms):
    counts = defaultdict(Counter)
    matches = Counter()
    groups_by_scope = defaultdict(set)
    for name,batch in groups.items():
        for _,track,scope,_,_,_ in batch:
            groups_by_scope[track,scope].add(name)
        matches['groups']+=1
        matches['singleton']+=len(batch)==1
        mixed = len({r[4] for r in batch})>1
        same = len({r[2] for r in batch})==1
        matches['different_keys']+=not same
        matches['mixed']+=mixed
        first = min(batch,key=lambda r:r[0])[5]['resolved']
        selections = ['all',batch[0][1]]
        if mixed and same:
            selections.append('contrasts')
            if batch[0][1]=='relation':
                selections.append('relation_contrasts')
                if len({r[3] for r in batch})==1:
                    selections.append('same_size')
        for category in selections:
            vals = counts[category]
            pos = [r for r in batch if r[4]=='present']
            neg = [r for r in batch if r[4]=='absent']
            vals.update(rows=len(batch),groups=1,pairs=len(pos)*len(neg),pos=len(pos),neg=len(neg))
            for method in list(arms)+['carry']:
                def outcome(row):
                    return first if method=='carry' else row[5][method]
                def correct(row):
                    return outcome(row)==row[4]
                series = counts[category+'/'+method]
                series['whole'] += all(map(correct,batch))
                series['pairs'] += sum(correct(p) and correct(n) for p,n in product(pos,neg))
                for row in batch:
                    status = 'correct' if correct(row) else 'unknown' if outcome(row)=='unknown' else 'error'
                    series[status]+=1
                    series[row[4]+'_'+status]+=1
    matches['distinct_scopes'] = len(groups_by_scope)
    matches['split_scopes'] = sum(len(v)>1 for v in groups_by_scope.values())
    return dict(counts=counts,structure=matches,corporate=None,delivery=None,phases=None)


def save(result, path, write):
    payload = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    if write:
        with path.open('xb') as f:
            f.write(payload)
    check(path.read_bytes().replace(b'\r\n',b'\n')==payload)
    print(sha(payload))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = compare(*samples(Path(sys.argv[1])))
    result['seal'] = LOCK
    save(result,DEST,len(sys.argv)==3)
