"""Private validation of locked observation 161, for use by a data holder.

python -E -B review161.py --observe U COMPLETION < INPUT > MASKS
python -E -B review161.py JOB SHA256 INPUT COMPLETION MASKS RECEIPTS REGISTRY INTERVALS APPLICATIONS
"""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys

import observe161 as observation
import review157 as applied
from assure151 import require, Output, original, HERE, LAB, digest
from prepare135 import pack

FILES = applied.FILES
PIN = 'b4fdd5d168cd2d7cfbbac7a10f839e49513fcfac5074266413fd820bef430747'


def profile():
    names = ('observe161.py','assure151.py','review157.py','observe149.py','review149.py',
             'intervals149.py','request139.py','measure138.py','prepare138.py','prepare135.py',
             'ownership108.py','measure135.py','model160.json','model160b.json','model161.json')
    lab = ('history','series','series_boundary','recurrence','tasks','deferred','checked',
           'ready','switch','observer','partial','run','receive','transition','context')
    paths = [HERE/name for name in names]+[LAB/f'phase_request_{k}.py' for k in lab]
    for path in paths:
        if path.suffix=='.py':
            require(Path(sys.modules[path.stem].__file__).resolve()==path.resolve())
    return sha256(pack({p.name:digest(p) for p in paths})).hexdigest()


def produce(source,target,u):
    require(profile()==PIN and '_phase_inline' not in sys.modules)
    raw = sha256()
    def feed():
        for line in source:
            raw.update(line)
            yield line
    sink = Output(target)
    limits,groups = observation.run(feed(),sink,u)
    require(profile()==PIN)
    return dict(profile=PIN, uncertainty_ns=u, stream=raw.hexdigest(),
                masks=sink.digest.hexdigest(), observations=sink.count, closed_groups=groups),limits


def observe(source,target,u,path):
    require(not path.exists())
    seal,_ = produce(source,target,u)
    with path.open('xb') as f:
        f.write(pack(seal)+b'\n')


def transcript(raw,masks,u,seal):
    out = BytesIO()
    expected,limits = produce(BytesIO(raw),out,u)
    require(out.getvalue()==masks and pack(expected)==pack(original._parse(seal)))
    return limits,expected['closed_groups']


def audit(data,u):
    previous = applied.base._audit_transcript(data,u,transcript)
    summary = applied._application_counts(data,u,previous)
    return dict(summary, profile=PIN, corporate_validation=None)


def review(job_path,pin,*paths):
    job = original._parse(original._pinned(job_path,pin))
    require(job.keys()==set(FILES)|{'uncertainty_ns','profile'} and job['profile']==PIN)
    data = {k:original._pinned(p,job[k]) for k,p in zip(FILES,paths,strict=True)}
    return audit(data,job['uncertainty_ns'])


def main(argv):
    try:
        if len(argv)==3 and argv[0]=='--observe':
            observe(sys.stdin.buffer,sys.stdout.buffer,int(argv[1]),Path(argv[2]))
            return 0
        if len(argv)!=len(FILES)+2:
            print(__doc__,file=sys.stderr)
            return 2
        print(json.dumps(review(*argv),sort_keys=True,allow_nan=False))
        return 0
    except (ValueError,TypeError,KeyError,StopIteration,OSError,RecursionError,
            OverflowError,AttributeError,IndexError):
        print('Invalid or incomplete observation.',file=sys.stderr)
        return 2


if __name__=='__main__':
    sys.exit(main(sys.argv[1:]))
