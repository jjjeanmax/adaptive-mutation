"""Audit disjoint account evidence for the 414 flags. No source rows retained."""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import gzip
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import external414 as ext
from external414 import check


def audit(data):
    check(len(data)==ext.SIZE and sha256(data).hexdigest()==ext.PIN)
    # First get the eligible post IDs using the original definition.
    flags, feedback, counts = ext.prepare(data)
    pairs = {k for k,v in flags.items() if len(v)==2}
    check(len(pairs)==38243)
    accounts = defaultdict(set)
    reviews = defaultdict(list)
    unknown = set()
    no_time = set()
    excluded_types = set()
    with gzip.GzipFile(fileobj=BytesIO(data)) as stream:
        for table,row in ext.selected(stream, Counter()):
            if not row[5].isdigit() or int(row[5]) not in pairs:
                continue
            post = int(row[5])
            if table==b'flag_logs':
                if row[8]==b'0' and row[1]==b'1' and row[13]==b"'spam'":
                    if row[4].isdigit() and int(row[4])>0:
                        accounts[post].add(row[4])
                    else:
                        unknown.add(post)
            elif row[8]==b'0':
                kind = row[4][1:-1].lower().rstrip(b'-').decode('ascii')
                if kind not in ext.TYPES:
                    excluded_types.add(post)
                    continue
                if row[12]==b'NULL':
                    no_time.add(post)
                    continue
                reviews[post].append((row[12],row[7],kind))
    out = defaultdict(Counter)
    for k in pairs:
        v = flags[k]
        seen = reviews[k]
        check(seen)
        kinds = {kind for _,_,kind in seen}
        check(kinds==set(feedback[k]))
        if v['auto']>=v['manual'] or v['auto']>=min(t for t,_,_ in seen):
            continue
        label = 'mixed' if len(kinds)!=1 else next(iter(kinds))
        out['strict'][label] += 1
        if k in no_time or k in excluded_types:
            out['unknown_time_or_type'][label]+=1
            continue
        if k in unknown or not accounts[k]:
            out['unknown_flag_id'][label]+=1
            continue
        disjoint = {user for _,user,_ in seen if user.isdigit() and int(user)>0
                    and user not in accounts[k]}
        out['eligible'][label]+=1
        if disjoint:
            out['different_id'][label]+=1
        else:
            out['no_separate_id'][label]+=1
        if len(disjoint)>=2:
            out['two_different_ids'][label]+=1
        if any(user in accounts[k] for _,user,_ in seen):
            out['overlap'][label]+=1
        if any(not user.isdigit() or int(user)<=0 for _,user,_ in seen):
            out['missing_review_id'][label]+=1
    ref = json.loads((HERE/'external414.json').read_bytes())
    check(out['strict']==ref['manual_and_retained_feedback_strictly_later'])
    check(out['strict']==out['unknown_time_or_type']+out['unknown_flag_id']+out['eligible'])
    check(out['eligible']==out['different_id']+out['no_separate_id'])
    return dict(prefix=ext.PIN,by_group=out,
                paired_missing_review_time=len(no_time),paired_other_type=len(excluded_types),
                paired_missing_flag_user=len(unknown))


if __name__=='__main__':
    buf = subprocess.check_output(['curl.exe','-q','-fsSL','-r',
                                  f'0-{ext.SIZE-1}','--max-time','500',ext.URL])
    result = audit(buf)
    path = Path(__file__).with_suffix('.json')
    if path.exists():
        check(json.loads(path.read_bytes())==result)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    print(result['by_group'])
