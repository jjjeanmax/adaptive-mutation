"""Only the start, trigger time and preceding review events reach infer()."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_review_purpose import Document, Edition, Record, infer

ROSTER = HERE/'roster188.jsonl'
PIN = 'f30cb7e954395ed4866fe8ec4ac2eb279904cde82b393dad219dd0c147998610'
FILES = [HERE/name for name in ('PLAN188.md','capture188.py','predict188.py')]
FILES += [LAB/(name+'.py') for name in ('phase_review_purpose','phase_approval_scope',
                                        'phase_invocation','phase_request_history')]


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation or snapshot')


def tasks(folder,dev):
    check(digest(ROSTER)==PIN)
    if dev:
        from capture188 import DEV
        roster = DEV
    else:
        roster = list(map(json.loads,ROSTER.read_bytes().splitlines()))
    path = folder/('dev188.jsonl' if dev else 'test188.jsonl')
    rows = list(map(json.loads,path.read_bytes().splitlines()))
    check([n for n,_ in rows]==[n for _,n,_ in roster])
    for (p,n,v),(_,row) in zip(roster,rows,strict=True):
        # The review source and job source were bound and checked at collection.
        # Names and keys for other work items are not model inputs.
        yield Edition(Document(p,str(n),'revision'),str(v)),row


def predict(edition,log,trigger,at):
    def run(delay):
        stream = tuple(Record(edition,t,t+delay,k) for t,k in log if t+delay<at)
        return infer(edition,trigger,at,stream,complete=True)
    normal = run(0)
    missing = infer(edition,trigger,at,(),complete=False)
    return (*normal[:4],run(60).combined,missing.combined)


def forecasts(folder,dev=False):
    for edition,row in tasks(folder,dev):
        yield [predict(edition,row['log'],job[1],job[2]) for job in row.get('jobs',[])]


def frozen(folder):
    pins = {f.name:digest(f) for f in FILES}
    snapshots = {}
    for group in ('test','dev'):
        data = folder/(group+'188.jsonl')
        h = sha256()
        n = 0
        for calls in forecasts(folder,group=='dev'):
            n += len(calls)
            h.update(json.dumps(calls,separators=(',',':')).encode('ascii')+b'\n')
        snapshots[group] = dict(data=digest(data),calls=n,predictions=h.hexdigest())
    return dict(pins=pins,snapshots=snapshots)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    result = frozen(Path(sys.argv[1]))
    path = HERE/'frozen188.json'
    if sys.argv[2:]:
        with path.open('x',encoding='ascii',newline='\n') as f:
            print(json.dumps(result,indent=2),file=f)
    check(result==json.loads(path.read_bytes()))
    print(result['snapshots'])
