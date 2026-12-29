"""Verify direct requests against subsequent installation, preserving the original decisions."""
from pathlib import Path
import itertools
from collections import Counter
import json
import re
import sys
from archive304 import HERE,fetch,digest,require,unpack,current,selected,write
from repeat304 import samples
from score304 import compare
from predict304 import info

ITEM=re.compile(r'([a-z0-9][a-z0-9+.-]*)(?::[\w-]+)?(?:\s*\(([^)]+)\))?')
ACTION=re.compile(r'^Setting up (\S+?)(?::[\w-]+)? \(([^)]+)\) ')
GET=re.compile(r'^Get:(\d+) (https?://\S+ noble(?:-\w+)?/\S+ \S+ (\S+) (\S+) (\S+) \[.+\])$')


def audit_one(cache,run,r):
    raw=fetch(cache,run['build_log_url'])
    require(r['log_sha256']==digest(raw) and run['self_link'].endswith('/'+str(r['job'])))
    lines=unpack(raw,95000000).splitlines()
    def first(s):
        return next(i for i,l in enumerate(lines) if l.startswith(s))
    update=first('Updating target for build PACKAGEBUILD-'+str(r['job']))
    calc=first('Calculating upgrade')
    sbuild=first('sbuild (Debian sbuild)')
    src=first('| Fetch source files')
    merged=first('Merged Build-Depends:')
    dep=first('Filtered Build-Depends:')
    start=next(i for i,l in enumerate(lines) if re.fullmatch(r'\| Build +\|',l))
    require(update<calc<r['get_line']-1<r['setup_line']-1<sbuild<src<merged<dep<start)
    require(sum(s.startswith('Filtered Build-Depends:') for s in lines[:start])==1)
    names={}
    for part in lines[dep].split(': ',1)[1].split(','):
        m=ITEM.fullmatch(part.strip())
        if not m:continue
        name,requirement=m.groups()
        if name in names:
            names[name]='multiple'
        else:
            names[name]=requirement or ''
    require('liblzma5' not in names)
    requests=[]
    installed={}
    for i in range(dep+1,start):
        get=GET.match(lines[i])
        if get and get[3] in names and get[4] in (r['arch'],'all'):
            requests.append((i,get))
        match=ACTION.match(lines[i])
        if match:
            installed.setdefault(match.groups(),[]).append(i)
    receipt={}
    if run['buildinfo_url']:
        data=fetch(cache,run['buildinfo_url'])
        require(digest(data)==r['buildinfo_sha256'])
        receipt=info(data,run)
    proof={}
    verified=0
    for i,m in requests:
        ordinal,key,pkg,arch,version=m.groups()
        matches=[j for j in installed.get((pkg,version),[]) if i<j]
        if len(matches)!=1:
            continue
        if receipt and receipt.get(pkg)!=version:
            continue
        requirement=names[pkg]
        form='multiple' if requirement=='multiple' else ('exact' if requirement.startswith('=') else
              'range' if requirement else 'bare')
        if form=='exact':
            require(requirement[1:].strip()==version)
        identity=digest(key.encode())
        require(identity not in proof)
        proof[identity]=(int(ordinal),form,pkg,version,i+1,matches[0]+1)
        verified+=1
    return dict(job=r['job'],update=update+1,calc=calc+1,sbuild=sbuild+1,
                fetch=src+1,requires=dep+1,begin=start+1,requested=len(requests),
                valid=verified,forms=Counter(v[1] for v in proof.values())),proof


def summarize(rows,proofs):
    pairs=[]
    for x,y in itertools.product(rows,repeat=2):
        if x['reason']=='xz' or y['reason']!='xz':
            continue
        left,right=proofs[x['job']],proofs[y['job']]
        common=set(left)&set(right)
        if not common:continue
        exact=[k for k in common if left[k][1]==right[k][1]=='exact']
        ordered=[k for k in common if left[k][0]==right[k][0]]
        same=x['source']==y['source']
        pairs.append(dict(jobs=[x['job'],y['job']],count=len(common),ordered=len(ordered),
                     exact=len(exact),same=same,first=(min(common) if same else None)))
    idx={x['job']:x for x in rows}
    def group(part):
        def decisions(arm):
            return Counter(compare(*(idx[j][arm] for j in pair['jobs'])) for pair in part)
        return dict(pairs=len(part),projects=len({idx[p['jobs'][0]]['source'] for p in part}),
                    exact=sum(bool(p['exact']) for p in part),ordered=sum(bool(p['ordered']) for p in part),
                    shared_operations=sum(p['count'] for p in part),
                    history=decisions('history'),fallback=decisions('fallback'))
    within=[p for p in pairs if p['same']]
    return dict(all=group(pairs),receiver=group(within),
                after=group([p for p in within if idx[p['jobs'][0]]['dispatch']>'2024-03-30']),
                per_pair=within)


def main(cache):
    rows=json.loads((HERE/'observations304.json').read_text('utf8'))['rows']
    manifests=json.loads((HERE/'exact304.json').read_text('utf8'))['records']
    old=json.loads((HERE/'controls304.json').read_text('utf8'))['records']
    plan=selected(cache)+samples(cache)
    runs={}
    for row in plan:
        for j in current(cache,row)[1]:
            if j['arch_tag']=='amd64' or row[1]=='fuse-zip':
                runs[int(j['self_link'].split('/')[-1])]=j
    details,proofs=[],{}
    for r in rows:
        rec,docs=audit_one(cache,runs[r['job']],r)
        details.append(rec)
        proofs[r['job']]=docs
    selected_rows=rows[:34]+rows[46:]
    for r,m,h in zip(selected_rows,manifests,old,strict=True):
        require(r['job']==m['job']==h['job'])
        r.update(history=h['answers']['history'],fallback=m['predictions']['fallback'])
    a=summarize(rows[:34],proofs)
    c=summarize(rows[46:],proofs)
    examples={}
    for pair in a['per_pair']+c['per_pair']:
        for j in pair['jobs']:
            k=pair['first']
            examples.setdefault(str(j),{})[k]=proofs[j][k]
    write('direct304.json',dict(records=details,april=a,repeated=c,examples=examples))
    for group in (a,c):
        print(group['all'],group['receiver'],group['after'])
    print('forms',sum((r['forms'] for r in details),Counter()))


if __name__=='__main__':
    main(Path(sys.argv[1]))
