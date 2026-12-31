"""Read only pinned public EchoLake log fields. Never replay actions or store logs."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from decimal import Decimal
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_login_origins import Origins, ROUTINE, ACCESS, BOTH, LoginHypotheses

BASE = ('https://huggingface.co/datasets/daveherrald/echolake-cloud-data-exfiltration/'
        'resolve/2f4146a8ceb6a3da3068ab344519c622be216ab4/releases/cloud-data-exfiltration/1.1.1/data/')
FILES = {
    'linux_auth.log.gz': (17086,'80f649369f13b15f0951b0b4127a7d274f20fa2e35153607d979395eb7050985'),
    'crowdstrike_fdr.jsonl.gz': (1498325,'bdf7c8f584efeb49ae368727f8a8286c169ef01431726e08d8770a2488627241')
}
US = 1_000_000
SEAL = 'seal404b.json'
RESULT = 'results404b.json'


def check(ok, text):
    if not ok:
        raise ValueError(text)


def read(name):
    size, pin = FILES[name]
    with urlopen(BASE+name,timeout=60) as stream:
        raw = stream.read(size+1)
    check(len(raw)==size and sha256(raw).hexdigest()==pin,'unexpected source')
    return gzip.decompress(raw).decode().splitlines()


def stamp(t):
    x = datetime.fromisoformat(t)
    check(x.tzinfo is not None, 'missing zone')
    return int(x.timestamp())*US+x.microsecond


def wall(hms):
    return stamp("2026-10-13T"+hms+"Z")


def logins():
    rows = read('linux_auth.log.gz')
    check(len(rows)==887,'unexpected auth stream')
    entries = []
    matched = {}
    seen = {}
    for line in rows:
        t, host, text = line.split(' ',2)
        found = re.fullmatch(r'sshd-session\[(\d+)\]: (.*)',text)
        if not found:
            continue
        pid, msg = found.groups()
        if msg.startswith('Accepted publickey '):
            words = msg.split()
            check(len(words)==11 and pid not in matched,'unsupported log')
            scope = (host,words[3],words[-1])
            source = seen.setdefault(words[5],object())
            matched[pid] = len(entries)
            entries.append([stamp(t),scope,source,pid,None])
        if 'pam_unix(sshd:session): session closed' in msg and pid in matched:
            entries[matched.pop(pid)][4] = stamp(t)
    check(len(entries)==7 and not matched and
          all(t<e for t,_,_,_,e in entries),'unresolved session')
    check(len({x[1] for x in entries})==1,'multiple scopes')
    check(all(a[0]<b[0] for a,b in zip(entries,entries[1:])), 'ambiguous order')
    return entries


def predictions(entries):
    def stream(lag=0, drop=None, absent=False, swap=None, original=False):
        monitor = Origins(history_lag=lag*US)
        answers = []
        for i,(t,_,src,_,_) in enumerate(entries):
            if i==drop:
                answers.append((BOTH,)*4)
                continue
            if swap==i:
                src = entries[0][2] if original else object()
            answers.append(monitor.issue(t,[None if absent else src])[0])
        return answers
    # Counterfactuals are created at every position. Select named subsets only when scoring.
    variants = dict(base=stream(), minute=stream(60), day=stream(86400),
                    missing=stream(absent=True))
    for j in range(len(entries)):
        variants[f'drop{j}'] = stream(drop=j)
        variants[f'new{j}'] = stream(swap=j)
        variants[f'reuse{j}'] = stream(swap=j,original=True)
    return variants


def truth(entries):
    grade = [ROUTINE]*len(entries)
    for hms in ('18:55:44','19:07:42'):
        i, = [j for j,e in enumerate(entries) if abs(e[0]-wall(hms))<US]
        check(grade[i]!=ACCESS,'duplicate match')
        grade[i]=ACCESS
    return grade


def score(outputs, y):
    result = {}
    for k,data in outputs.items():
        modes = {}
        for j,name in enumerate(LoginHypotheses._fields):
            tbl = []
            for v in (ROUTINE,ACCESS):
                calls = [r[j] for r,g in zip(data,y,strict=True) if g==v]
                tbl.append([len(calls),calls.count(v),sum(not u&v for u in calls)])
            modes[name]=tbl
        result[k]=modes
    counter = {}
    for arm,target in [('new',ROUTINE),('reuse',ACCESS)]:
        pred = [outputs[arm+str(i)][i][3] for i,v in enumerate(y) if v==target]
        counter[arm]=[len(pred),pred.count(target),sum(not x&target for x in pred)]
    return dict(observed={k:v for k,v in result.items() if not k.startswith(('new','reuse'))},
                altered_one_at_time=counter)


def begin(p):
    return int(Decimal(p['ProcessStartTime'])*US)


def sensor(p):
    return int(p['timestamp'])*1000


def process_view(entries, y):
    rows = [json.loads(s) for s in read('crowdstrike_fdr.jsonl.gz')]
    check(len(rows)==12293,'unexpected FDR stream')
    ps = [p for p in rows if 'ProcessStartTime' in p]
    check(len(ps)==2744 and len({p['aid'] for p in ps})==1,'unexpected host')
    parents = {p['TargetProcessId']:p for p in ps}
    check(len(parents)==len(ps),'duplicate process')
    matches = Counter()
    for t,_,_,pid,_ in entries:
        found = [p for p in ps if p.get('RawProcessId')==pid]
        matches['pid'] += int(bool(found))
        matches['active_pid'] += int(any(begin(p)<=t and
              (not p.get('ProcessEndTime') or t<int(Decimal(p['ProcessEndTime'])*US))
              for p in found))
    # Retrospective sample, including children with a parent observed later.
    ssh = {k:p for k,p in parents.items() if p.get('ParentBaseFileName')=='sshd-session'
           and p['ImageFileName'].rsplit('/',1)[-1]=='bash'}
    counts = Counter()
    groups = defaultdict(Counter)
    first = {}
    windows = [('S3','18:56:42','18:56:42'),('S5','18:59:23','19:00:48'),
               ('S6','19:02:43','19:04:45')]
    for p in ps:
        t = begin(p)
        d = sensor(p)-t
        counts['all'] += 1
        counts['all_early'] += int(0<=d<250000)
        parent = p['ParentProcessId']
        if parent not in ssh:
            continue
        counts['child'] += 1
        if parent not in first or sensor(p)<first[parent]:
            first[parent]=sensor(p)
        before = sensor(ssh[parent])<sensor(p)
        counts['parent_present'] += int(before)
        counts['early'] += int(0<=d<250000)
        counts['both'] += int(before and 0<=d<250000)
        # A boundary tie cannot identify the one live session. Count all candidates.
        possible = [j for j,(s,_,_,_,e) in enumerate(entries) if s<=t<=e]
        partial = [j for j,(s,_,_,_,_) in enumerate(entries) if s<=t]
        for name,cases in [('complete',possible),('without_ends',partial)]:
            counts[name+('_none' if not cases else '_one' if len(cases)==1 else '_many')] += 1
        tag = 'unknown'
        if len(possible)==1:
            if y[possible[0]]==ROUTINE:
                tag = 'routine'
            else:
                for name,lo,hi in windows:
                    if wall(lo)-US<=t<wall(hi)+2*US:
                        tag = name
        counts[tag] += 1
        user=p.get('UserName')
        if not user:
            counts['missing_user']+=1
        else:
            groups[user,p['ImageFileName']][tag]+=1
    counts['first_children']=len(first)
    counts['parent_before_first']=sum(sensor(ssh[k])<t for k,t in first.items())
    pairs={}
    for a,b in [('routine','S3'),('routine','S5'),('routine','S6'),('S5','S6')]:
        pairs[a+'_'+b] = dict(groups=sum(bool(g[a] and g[b]) for g in groups.values()),
                                disjoint=sum(min(g[a],g[b]) for g in groups.values()))
    return dict(counts=dict(counts), compare=pairs, join=dict(matches), shells=len(ssh))


def git(*args):
    return subprocess.check_output(['git',*args],cwd=HERE)


def record(file,data):
    with (HERE/file).open('x',encoding='utf8',newline='\n') as f:
        json.dump(data,f,sort_keys=True,indent=1)
        f.write('\n')


def run(verify):
    for f in (HERE/'PLAN404B.md',HERE/'capture404b.py',LAB/'phase_login_origins.py'):
        path=f.relative_to(HERE.parents[1]).as_posix()
        check(f.read_bytes().replace(b'\r\n',b'\n')==git('show','HEAD:'+path),'unpublished code')
    entries = logins()
    forecasts = predictions(entries)
    seal=dict(inputs=FILES, positions=len(entries),
              predictions=sha256(json.dumps(forecasts,sort_keys=True).encode()).hexdigest())
    if not verify:
        record(SEAL,dict(program=git('rev-parse','HEAD').decode().strip(),**seal))
        print('sealed',len(entries),flush=True)
        for _ in range(600):
            if subprocess.run(['git','show','HEAD:./'+SEAL],cwd=HERE,capture_output=True).returncode==0:
                break
            time.sleep(2)
        else:
            raise TimeoutError('seal')
    stored=json.loads(git('show','HEAD:./'+SEAL))
    check(all(stored[k]==v for k,v in json.loads(json.dumps(seal)).items()),'seal mismatch')
    y = truth(entries)
    result = dict(predictions=seal['predictions'],logins=score(forecasts,y),
                  processes=process_view(entries,y))
    if verify:
        check(json.loads((HERE/RESULT).read_bytes())==result,'result mismatch')
    else:
        record(RESULT,result)
    print(result['processes'])


if __name__=='__main__':
    check(sys.argv[1:] in (['--collect'],['--verify']),'specify mode')
    run(sys.argv[1:]==['--verify'])
