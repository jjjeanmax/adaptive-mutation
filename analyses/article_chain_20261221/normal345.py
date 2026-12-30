"""Passive prefix controls. Run python -I -B normal345.py. No external actions."""
import ast
from collections import Counter, defaultdict
from hashlib import file_digest
from itertools import product
import json
from pathlib import Path
import sys
from zipfile import ZipFile

LAB = Path(__file__).resolve().parents[2]/'experiments/article2-attack-state-lab-v02'
BASE = Path('G:/dissertation/Lab02/archive-20261229')
PINS = {
    'r07_scenarios.py':'1184786db432ebb60c7f0920b50ef0fd06f7c3bb3b1fdd5cac75639f2ad39465',
    'phase_routine_language.py':'93a57b8e325b9fa77650ad3583a4b95b2f0d80bee9cd335fabfd6873bbf8084d',
    'independent_telemetry.jsonl':'e6ce19cfb383bb8fa2975c0b888fba5784fac7c7d8933a6eededc66ce23263e0',
    'telemetry.jsonl':'f63220948d9fb675d3d6c70932861d45326aabd5707b316e66c043664e7633fe',
    'doc.zip':'4e3607f2fad1f2ad33bd79ea1623bbec68ba92d61ffda636fb960a63472bc378',
    'queue.zip':'8d2546a4a636d762f97e9d311386ada61c18a9a68f4dda2fef3bee17778fad06',
    'text.zip':'750bdc3f33e23ee829d284a6f05e81e36e862fd237e723fa1a5dbc835837920f',
    'translate.zip':'ecd2cc2414f4fa7da9682e6a6d84de63214f999c84e13fbb4bd3dc994837139d',
}
CLOUD = ('01cf810464b0818d4fb2c42b468eeac26192c8a339e73200cbc27d7346f52f64',
         '09694486a5336f6771b8062e9fe269779bb91ec100214ba5f40b31f5c49b8183',
         'd5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0')


def require(ok):
    if not ok:
        raise ValueError('inconsistent observation or source')


def verify(path):
    if path.suffix == '.zip':
        require(path.resolve(strict=True).drive.upper() == 'G:')
    with path.open('rb') as f:
        require(file_digest(f,'sha256').hexdigest() == PINS.get(path.name,path.stem))
    return path


def prefixes():
    """Yield (control, immutable rows). Final row deliberately has no outcome.
    Each row is (method, kind, site, status, key_before, key_after).
    Independent abstract serial observations, no real requests or labels.
    """
    register = ('POST',3,0,401,'old','old')
    opened = ('POST',3,0,200,'old','new')
    read = ('GET',2,0,None,'new',None)
    for count in range(19):
        yield 'repeat', (register,)*count+(opened,read)
    for a,b in product(range(1,7),repeat=2):
        def denied(k):
            return ('POST' if k in (3,4) else 'GET',k,0,401,'old','old')
        yield 'equal' if a==b else 'mixed', (denied(a),denied(b),opened,read)
    yield 'other_site', (register,register,opened,('GET',2,1,None,'new',None))
    yield 'no_rotation', (register,register,('POST',3,0,200,'old','old'),
                           ('GET',2,0,None,'old',None))
    yield 'mixed_service', (register,('POST',3,1,401,'old','old'),opened,read)


def language():
    verify(LAB/'phase_routine_language.py')
    sys.path.insert(0,str(LAB))
    from phase_routine_language import RoutineLanguage, Call, Result
    t = defaultdict(Counter)
    for name,rows in prefixes():
        observer = RoutineLanguage()
        for i,(verb,kind,site,status,old,new) in enumerate(rows):
            token = f'event{i}'
            answer = observer.begin(i+1,Call(token,old,verb,site,kind))
            if i+1 == len(rows):
                require(status is None and new is None)
                break
            observer.close(Result(token,new,status,False))
        # Direct acceptance criterion for this particular family of words only.
        reference = (rows[-2:] == (('POST',3,0,200,'old','new'),('GET',2,0,None,'new',None))
                     and all(r==('POST',3,0,401,'old','old') for r in rows[:-2]))
        require(answer == reference)
        t[name].update(n=1,admitted=answer)
    return t


def streaks(events):
    pending = []
    for e in events:
        if e['status']==401:
            pending.append(e)
        else:
            require(e['status']==200)
            if len(pending)>=2:
                yield pending+[e]
            pending=[]


def r07(filename):
    path = verify(LAB/'results/r07_review_20261104'/filename)
    source = ast.parse(verify(LAB/'r07_scenarios.py').read_text('utf8'))
    benign, = (ast.literal_eval(node.value) for node in source.body if isinstance(node,ast.Assign)
               and getattr(node.targets[0],'id',None)=='BENIGN')
    require('auth_retries' in benign)
    families = defaultdict(list)
    reads = windows = 0
    with path.open(encoding='utf8') as f:
        for line in f:
            row = json.loads(line)
            if row['scenario']!='auth_retries':
                continue
            require(row['state_label']==row['attack_binary']==0)
            windows += 1
            for event in row['events']:
                require(event['session_id']==row['family_id'])
                reads += event['source']=='http' and event['method']=='GET'
                families[row['family_id']].append(event)
    totals, lengths, filtered = Counter(), Counter(), Counter()
    for data in families.values():
        events = sorted(data,key=lambda x:x['received_s'])
        require(all(a['received_s']<b['received_s'] and a['occurred_s']<b['occurred_s']
                    for a,b in zip(events,events[1:])))
        require(len({(e['subject_id'],e['session_id'],e['target']) for e in events})==1)
        buckets = defaultdict(list)
        for e in events:
            require((e['source'],e['operation'])==('auth','auth_attempt') and
                    (e['status'],e['result']) in ((401,'failure'),(200,'success')))
            totals[e['result']]+=1
            buckets[e['object_id']].append(e)
        seen = list(streaks(events))
        totals['with_chain']+=bool(seen)
        for run in seen:
            lengths[len(run)-1]+=1
            totals['same_last_two_and_success']+=len({e['object_id'] for e in run[-3:]})==1
            totals['three_accounts']+=len({e['object_id'] for e in run})==3
        for seq in buckets.values():
            for run in streaks(seq):
                filtered[len(run)-1]+=1
    return dict(n_sessions=len(families), windows=windows, reads=reads, totals=totals,
                consecutive=lengths, after_filtering_accounts=filtered)


def external():
    cloud, azure = {}, {}
    for digest in CLOUD:
        path = verify(BASE/'evidence/lab02-cloud-observations'/(digest+'.zip'))
        with ZipFile(path) as z:
            name, = z.namelist()
            records = json.loads(z.read(name))['Records']
            t = Counter(n=len(records))
            for e in records:
                if e['eventName']=='ConsoleLogin':
                    code = e['responseElements']['ConsoleLogin']
                    require(code in ('Failure','Success'))
                    t[code]+=1
                t['reads'] += e['eventName']=='GetObject'
            cloud[name]=t
    for name in ('doc','queue','text','translate'):
        path = verify(BASE/'measurements/http-activity-140'/(name+'.zip'))
        t = Counter()
        with ZipFile(path) as z:
            for filename in z.namelist():
                if not filename.endswith('.json'):
                    continue
                doc = json.loads(z.read(filename))
                if not isinstance(doc,dict) or 'Entries' not in doc:
                    continue
                codes=[e['StatusCode'] for e in doc['Entries']]
                t.update(n=1,denied=codes.count(401)>0,repeated=codes.count(401)>1,
                         consecutive=any(a==b==401 for a,b in zip(codes,codes[1:])))
        azure[name]=t
    return dict(cloud=cloud,azure=azure)


if __name__ == '__main__':
    require(len(sys.argv)==1)
    result = dict(routine=language(),primary=r07('telemetry.jsonl'),
                  second=r07('independent_telemetry.jsonl'),external=external())
    print(json.dumps(result,sort_keys=True))
