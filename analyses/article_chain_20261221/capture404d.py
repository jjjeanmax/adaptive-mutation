"""Conditional diagnostics on a pinned offline exercise. No traffic to study systems."""
from collections import Counter
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture404b import HERE, BASE, FILES, US, read, stamp, wall, begin, sensor, check, git, record

FDR = 'crowdstrike_fdr.jsonl.gz'
CLOUD = 'aws_cloudtrail.jsonl.gz'
SIZE = 78481192
PIN = 'c247ecbbfe9e2162a6e49cb24d0a76d537876cbbc1eea3f1e4bbb42735ed2500'
# Only for the retrospective subset designated in the public README, never for predictions.
ROLE, SOURCE, TARGET = (
    'cf9066f72bdcbbe8a9de9ed6f7e89c64bfc4a824d665af2c26aefcee4bbd298a',
    '9b789f8c1fd6b1fc43a8b844413d3328b60c671abe4119d2782729926a1e7632',
    '40177d052c1ec6e4196869bccee337622e93a0ea3beb53a23360eba6fd4c30b6')
SEAL = 'seal404d.json'
RESULT = 'results404d.json'
Q3, Q5, BOTH = 8, 32, 40
WINDOWS = {
    'S5': (wall('18:59:23'), wall('19:00:49')),
    'S6': (wall('19:02:43'), wall('19:04:46')),
}


def action(text):
    # Retain no names, arguments, or paths in the output.
    terms = (text or '').lower().split()
    if any(v in ('sync','cp','copy','download') for v in terms):
        return Q5
    if any(re.fullmatch(r'(?:ls|list|get|describe|status)(?:-[a-z0-9-]+)?',v) for v in terms):
        return Q3
    return BOTH


def processes():
    rows = [json.loads(s) for s in read(FDR)]
    ps = [p for p in rows if 'ProcessStartTime' in p]
    check(len(ps)==2744 and len({p['aid'] for p in ps})==1,'process scope')
    parents = {p['TargetProcessId']:sensor(p) for p in ps
               if p.get('ParentBaseFileName')=='sshd-session'
               and p['ImageFileName'].rsplit('/',1)[-1]=='bash'}
    check(len(parents)==12,'parent scope')
    out = []
    fields = Counter()
    for p in ps:
        parent = p['ParentProcessId']
        if parent in parents and p['ImageFileName'].rsplit('/',1)[-1]=='aws':
            fields.update(k.lower() for k,v in p.items() if v and
                          k.lower() in ('requestid','awsrequestid','cloudtraileventid'))
            out.append((begin(p),sensor(p),max(sensor(p),parents[parent]),action(p.get('CommandLine'))))
    return sorted(out),dict(fields)


def tagged(x,tag):
    return bool(x) and sha256(str(x).encode()).hexdigest()==tag


def cloud():
    with urlopen(BASE+CLOUD,timeout=100) as stream:
        raw = stream.read(SIZE+1)
    check(len(raw)==SIZE and sha256(raw).hexdigest()==PIN,'unexpected CloudTrail source')
    counts, ids, requests = Counter(), set(), set()
    matches, by_stage = {s:[] for s in WINDOWS}, {s:Counter() for s in WINDOWS}
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:
        for line in z:
            p = json.loads(line)
            counts['rows'] += 1
            event_id = p.get('eventID')
            if event_id:
                if event_id in ids:
                    counts['duplicates'] += 1
                    continue
                ids.add(event_id)
            else:
                counts['missing_event_id'] += 1
            t = stamp(p['eventTime'])
            check(t%US==0,'unexpected timestamp precision')
            user = p.get('userIdentity') or {}
            issuer = (user.get('sessionContext') or {}).get('sessionIssuer') or {}
            name = issuer.get('userName')
            source = p.get('sourceIPAddress')
            role, host = tagged(name,ROLE), tagged(source,SOURCE)
            if role or host:
                counts['both' if role and host else ('role_only' if role else 'source_only')] += 1
            get = p.get('eventName')=='GetObject' and p.get('eventSource')=='s3.amazonaws.com'
            fail = bool(p.get('errorCode') or p.get('errorMessage'))
            payload = p.get('requestParameters') or {}
            target = get and isinstance(payload,dict) and tagged(payload.get('bucketName'),TARGET)
            if target and not fail:
                counts['read_scope' if role and host else 'read_other'] += 1
            for stage,(start,end) in WINDOWS.items():
                if not start<=t<end:
                    continue
                a = by_stage[stage]
                a['all'] += 1
                a['no_issuer'] += int(not name)
                a['no_source'] += int(not source)
                if not (role and host):
                    a['role_only' if role else ('source_only' if host else 'other')] += 1
                    a['other_get'] += int(get)
                    continue
                req = p.get('requestID')
                if req:
                    a['duplicate_request'] += int(req in requests)
                    requests.add(req)
                else:
                    a['missing_request'] += 1
                a['events'] += 1
                a['errors'] += int(fail)
                a['get'] += int(get)
                a['target'] += int(target and not fail)
                matches[stage].append((t,target and not fail))
    check(counts['rows']==261801,'incomplete stream')
    counts['unique_event_ids'] = len(ids)
    return counts,by_stage,{k:sorted(v) for k,v in matches.items()}


def evidence(rows,t,column,lag,optimistic):
    # Age at the start of the cloud second is measured from the delayed receipt.
    latest = None
    mask = 0
    for row in rows:
        at = row[column]+lag
        if at<t-60*US or at>=t+optimistic*US:
            continue
        if latest is None or latest<at:
            latest,mask = at,row[-1]
        elif latest==at:
            mask |= row[-1]
    return mask


def tally(values):
    count=Counter(values)
    return [count[k] for k in (Q3,Q5,BOTH,0)]


def compare(matches, rows):
    def one(events,subset=rows,column=1,lag=0,optimistic=False):
        return tally(evidence(subset,t,column,lag,optimistic) for t in events)

    result={}
    for s,events in matches.items():
        lo,hi=WINDOWS[s]
        sent=[p for p in rows if lo-US<=p[0]<hi+US]
        result[s]=dict(actions=tally(p[-1] for p in sent), first=tally(
            p[-1] for p in sent if p[0]==sent[0][0]),
            early=sum(0<=p[1]-p[0]<250000 for p in sent),
            early_parent=sum(0<=p[2]-p[0]<250000 for p in sent),
            lag_ms=[(p[1]-p[0])//1000 for p in sent])
        for kind,ts in [('all',[t for t,_ in events]),('target',[t for t,ok in events if ok])]:
            first=[t for t in ts if t==ts[0]]
            for sub,subset in ((kind,ts),(kind+'_first',first)):
                result[s][sub] = dict(
                    sensor=one(subset), parent=one(subset,column=2), ideal=one(subset,column=0),
                    possible=one(subset,optimistic=True), parent_possible=one(subset,column=2,optimistic=True),
                    no_type=one(subset,[(*p[:3],BOTH) for p in rows]),
                    lag={str(ms):one(subset,lag=ms*1000) for ms in (250,1000,3000)},
                    drop=[one(subset,rows[:j]+rows[j+1:]) for j in range(len(rows))])
    return result


def main(mode):
    for name in ('PLAN404D.md','capture404d.py','capture404b.py'):
        check((HERE/name).read_bytes().replace(b'\r\n',b'\n')==git('show','HEAD:./'+name),'local change')
    rows,fields=processes()
    seal=dict(processes=len(rows), source=FILES[FDR][1],
              predictions=sha256(json.dumps(rows).encode()).hexdigest())
    if mode=='--seal':
        record(SEAL,dict(program=git('rev-parse','HEAD').decode().strip(),**seal))
        print('sealed',len(rows))
        return
    old=json.loads(git('show','HEAD:./'+SEAL))
    check(all(old[k]==v for k,v in seal.items()),'projection changed')
    check(git('show',old['program']+':./capture404d.py')==git('show','HEAD:./capture404d.py'),'program changed')
    counts,by_stage,matches=cloud()
    result=dict(**seal,cloud=PIN,totals=counts,scope=by_stage,fields=fields,
                timing=compare(matches,rows))
    if mode=='--score':
        record(RESULT,result)
    else:
        check(json.loads((HERE/RESULT).read_bytes())==result,'aggregate mismatch')
    print(counts,by_stage)


if __name__=='__main__':
    check(sys.argv[1:] in (['--seal'],['--score'],['--verify']),'specify mode')
    main(sys.argv[1])
