"""Independent recount of the only sealed 312T capture. No worker is run here."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
DEST = HERE/'score312t.json'
DUE = 250_000_000


def require(ok):
    if not ok:
        raise ValueError('inconsistent measurement, scope or source')


def read(path):
    return path.read_bytes().replace(b'\r\n',b'\n')


def formula(n):
    return n*(n+1)*(2*n+1)//6


def classify(entry,done):
    if entry is None:
        return 'absent',None
    observed,state,received,registered = entry
    require(0<observed<=received)
    if registered is None:
        require(state=='unverified')
        return 'unverified',None
    require(state=='withdrawn' and received<=registered)
    dt = registered-done
    if registered<done:
        return 'early',dt
    if observed<done:
        return 'premature_observation',dt
    if not done<observed<received<registered:
        return 'tied',dt
    if dt>=DUE:
        return 'late',dt
    return 'timely',dt


def distribution(values):
    ordered = sorted(values)
    n = len(ordered)
    return dict(n=n,minimum=ordered[0],median_low=ordered[(n-1)//2],
                p95=ordered[(95*n-1)//100],maximum=ordered[-1])


def audit_steps(r,limit,m):
    require(r['result']==formula(limit))
    steps = r['steps']
    require(len(steps)==2+formula(4096+limit%13)%3)
    last = 0
    for j,item in enumerate(steps):
        require(item['first']==last+1 and item['first']<=item['last']<=limit)
        require(item['entered']<=item['calculated']<=item['released'])
        require(item['subtotal']==formula(item['last']))
        require(item['writer'] is (j==0 or m not in ('hidden','unverified')))
        if j==0:
            require(item['last']==4096+limit%13 and item['changed_thread'] is None)
        else:
            prev = steps[j-1]
            require(item['changed_thread'] is True)
            require(prev['calculated']<=prev['offered']<=item['entered']<=prev['accepted']
                    <=prev['released']<=item['calculated'])
        last = item['last']
    require(last==limit and steps[-1]['calculated']==r['done'])
    if m=='extra':
        require(r['extra_release_upper']>=r['done']+DUE)
    return len(steps)-1


def score(data):
    require(data['unit']=='ns' and data['last_application_messages']==0)
    modes = ('proper','extra','hidden','unverified')
    plan = [(m,l) for m in modes for l in (0,1) for _ in range(4)]
    Random(312).shuffle(plan)
    counts,dt = defaultdict(Counter),defaultdict(list)
    checks,hops = Counter(),Counter()
    for i,((m,line),case) in enumerate(zip(plan,data['sessions'],strict=True)):
        require(case['mode']==m)
        first,second,aux = (case[k] for k in ('first','second','neighbor'))
        require(first['task']==[i,line,1] and second['task']==[i,line,2] and aux['task']==[i,1-line,1])
        require(aux['result']==formula(aux['last']) and aux['last']>=2048)
        require(aux['entered']<=aux['busy']<=first['steps'][0]['entered']<first['done']
                <=second['steps'][0]['entered']<second['done']<=aux['done']<=aux['released'])
        checks['neighbor_held'] += all(aux[tag][path] for tag in ('after_one','after_two')
                                      for path in ('pipe','root'))
        checks['reused_across_generations'] += second['common_workers']>0
        checks['reused_across_sessions'] += second['workers_seen_earlier']>0
        checks['sessions'] += 1
        replay = second['replay']
        require(replay[0]==first['pipe'][0] and replay[2]>=second['installed']['pipe'])
        checks['replay_rejected'] += (replay[1]=='foreign_or_closed' and replay[-1] is None
                                       and all(second['before'].values()))
        for name,r in (('first',first),(m,second),('neighbor',aux)):
            entered = r['entered'] if name=='neighbor' else r['steps'][0]['entered']
            if name!='neighbor':
                n = audit_steps(r,(160000 if name=='first' else 180000)+i,name)
                hops[str(n)] += 1
            for path in ('pipe','root'):
                require(r['installed'][path]<=entered)
                event = r[path]
                if event is not None:
                    require(event[0]>=entered)
                status, delay = classify(event,r['done'])
                require(r['after'][path] is (delay is None))
                key = name+'/'+path
                counts[key][status] += 1
                counts[key]['n'] += 1
                if delay is not None:
                    dt[key].append(delay)
            counts[name+'/application'].update(n=1,absent=1)
    require(checks['sessions']==32 and sum(hops.values())==64 and len(hops)>1)
    good = all(counts[k+'/pipe']['timely']==counts[k+'/pipe']['n']
               for k in ('first','proper','neighbor'))
    safe = checks['neighbor_held']==checks['replay_rejected']==32
    return dict(checks=checks,hops=hops,counts=counts,registered_minus_end_ns={
        k:distribution(v) for k,v in dt.items()},valid_transfers_timely=good,
        no_neighbor_or_replay_error=safe,unverified_blocked=counts['unverified/pipe']['unverified']==8)


def verify(seal):
    raw = read(HERE/'records312t.json')
    require(sha256(raw).hexdigest()==seal)
    data = json.loads(raw)
    files = (HERE/'PLAN312T.md',HERE/'live312t.py',HERE/'score312t.py',
             LAB/'phase_task_last_writer.py',LAB/'tests'/'test_phase_task_last_writer.py')
    require(data['sources']=={p.name:sha256(read(p)).hexdigest() for p in files})
    return dict(seal=seal,**score(data))


if __name__=='__main__':
    require(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = verify(sys.argv[1])
    raw = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    if len(sys.argv)==3:
        with DEST.open('xb') as f:
            f.write(raw)
    require(read(DEST)==raw)
    print(result['checks'],result['hops'],result['counts'])
