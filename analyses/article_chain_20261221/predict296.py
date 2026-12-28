"""Replay a prefix of each public metadata stream without the investigation labels."""
from collections import defaultdict
from history296 import UPDATES,TIMES
from capture296 import HERE,JOBS,PAIRS,NAMES,sha,check,save,ms,json,sys,Path
sys.path.insert(0,str(HERE.parents[1]/'experiments/article2-attack-state-lab-v02'))
import phase_release_context as alg

OUT = HERE/'forecasts296.json'


def pins():
    paths = (Path(__file__),Path(alg.__file__),JOBS,PAIRS,NAMES,TIMES,UPDATES,
             HERE/'capture296.py',HERE/'history296.py',HERE/'PLAN296.md',HERE/'PLAN296B.md')
    return {p.name:sha(p) for p in paths}


def changes(history,window=1000):
    revisions = [item for day in history.values() for item in day['commits']]
    for day in history.values():
        for event in day['events']:
            at = ms(event['at'])
            candidates = [r for r in revisions if 0<=at-ms(r['at'])<=window
                          and event['revision'] in (None,r['revision'])]
            if len(candidates)==1:
                revision, = candidates
                yield at,revision['revision'],tuple(revision['parents'])
            else:
                yield at,None,()


def simulate(requests,jobs,updates,manifests,registered,*,start='active',lag=0,document_lag=0,
             update_lag=0,drop_end=False,hide=False,guard=0,refresh=False):
    context = alg.ReleaseContext()
    arrivals = []
    def add(at,kind,*args):
        arrivals.append((at,kind,args))
    def document(rev,at):
        if not hide:
            for name,version in manifests.get(rev,{}).items():
                if version:
                    add(at,'document',rev,name,version,at)
    for job in jobs:
        at = ms(job[start])
        rev = job['revision']
        k = job['job']
        add(at+lag,'observe',alg.Notice(at+lag,at,k,True,rev))
        document(rev,at+document_lag)
        if not drop_end:
            stop = ms(job['closed'])
            add(stop+lag,'observe',alg.Notice(stop+lag,stop,k,False,None))
    for name,catalogue in registered.items():
        for version,t in catalogue.items():
            if t:
                at = ms(t)
                add(at,'register',name,version,at,at)
    if refresh:
        for at,rev,parents in updates:
            when = at+update_lag
            add(when,'observe',alg.Update(when,at,rev,parents))
            document(rev,when+document_lag)
    arrivals.sort(key=lambda t:t[0])
    idx = 0
    results = []
    for at,name,proposed in requests:
        decision = at-guard
        while idx<len(arrivals) and arrivals[idx][0]<decision:
            _,method,args = arrivals[idx]
            getattr(context,method)(*args)
            idx += 1
        if idx<len(arrivals) and arrivals[idx][0]==decision and arrivals[idx][1]!='register':
            answer = alg.Result(alg.Finding.TIED)
        else:
            answer = context.issue(decision,name,proposed,refresh=refresh)
        results.append([answer.finding.value,answer.key,answer.registered_before,answer.revised])
    return results


def cases():
    for field in ('started','active'):
        for delay in (0,60,300):
            yield f'{field}/both/{delay}',dict(start=field,lag=1000*delay,document_lag=1000*delay)
    for factor in ('lag','document_lag'):
        for delay in (60,300):
            yield f'{factor}/{delay}',{factor:delay*1000}
    yield 'missing_end',dict(drop_end=True)
    yield 'missing_version',dict(hide=True)
    yield 'guard',dict(guard=1000)
    for guard in (0,1000):
        for delay in (0,1,5,10,30,60):
            yield f'update/{guard}/{delay}',dict(update_lag=1000*delay,guard=guard,refresh=True)


def inputs():
    jobs = json.loads(JOBS.read_bytes())['jobs']
    requests = sorted((ms(t['at']),name,t['version'])
                      for name,row in json.loads(PAIRS.read_bytes()).items() for t in row)
    check(len(requests)==len(set(requests))==168)
    return (requests,jobs,list(changes(json.loads(UPDATES.read_bytes()))),
            json.loads(NAMES.read_bytes()),json.loads(TIMES.read_bytes()))


def capture():
    args = inputs()
    answers = {label:simulate(*args,**params) for label,params in cases()}
    return dict(pins=pins(),rows=answers)


if __name__=='__main__':
    save(OUT,capture(),sys.argv[1:])
    print(sha(OUT))
