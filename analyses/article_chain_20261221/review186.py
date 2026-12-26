"""Passive holder-side review with an independently committed matching plan.

python -E -B review186.py --observe U PLAN_SHA256 COMPLETION < INPUT > MASKS
python -E -B review186.py PLAN PLAN_SHA256 JOB JOB_SHA256 INPUT COMPLETION MASKS RECEIPTS REGISTRY INTERVALS APPLICATIONS OPERATIONS
"""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import sys

import episodes170
import matched163 as matched
import review177 as prior
import observe186 as observation
import phase_request_omission_ready
import review170 as old
import review161 as base
from review161 import HERE, LAB, Output, applied, digest, original, pack, require

FILES = (*base.FILES, 'operations')
PIN = '74d575908cb0d072f8a1b90a8ab4a76de732849e84d02618832a1e6b77e5cd05'


def profile():
    """Verify all 177 dependencies plus this observer, engine and reviewer."""
    require('_phase_inline' not in sys.modules and prior.profile()==prior.PIN)
    added = ('observe186','review177')
    lab = ('catalog','conflict','early','frontier','gap_policy','lazy','local','omission',
           'omission_ready','quiet','ranges','sample','sqlite_probe','restored')
    paths = [HERE/(name+'.py') for name in added]+[LAB/f'phase_request_{k}.py' for k in lab]
    for path in paths:
        require(Path(sys.modules[path.stem].__file__).resolve()==path.resolve())
    hashes = {p.name:digest(p) for p in paths}
    path = HERE/'review186.py'
    require(Path(__file__).resolve()==path.resolve())
    src = path.read_bytes().replace(b'\r\n',b'\n')
    token = f"\nPIN = '{PIN}'\n".encode('ascii')
    require(src.count(token)==1)
    hashes[path.name] = sha256(src.replace(token,b'\nPIN = None\n')).hexdigest()
    return sha256(pack(dict(inherited=prior.PIN, added=hashes))).hexdigest()


def validate(plan):
    require(plan['profile']==PIN)
    # Reuse the fixed 163 schema and uniqueness checks, including task roles.
    matched.validate(dict(plan,profile=base.PIN))


def produce(source,target,u,plan_pin):
    """Only the opaque plan digest enters this stage, never the paired labels."""
    observation.wire.ns(u)
    require(re.fullmatch('[a-f0-9]{64}',plan_pin) and profile()==PIN)
    raw = sha256()
    def feed():
        for line in source:
            raw.update(line)
            yield line
    sink = Output(target)
    limits,groups = observation.run(feed(),sink,u)
    require(profile()==PIN)
    return dict(profile=PIN, uncertainty_ns=u, plan_sha256=plan_pin,
                stream=raw.hexdigest(), masks=sink.digest.hexdigest(),
                observations=sink.count, closed_groups=groups),limits


def observe(source,target,u,plan_pin,path):
    require(not path.exists())
    seal,_ = produce(source,target,u,plan_pin)
    with path.open('xb') as f:
        f.write(pack(seal)+b'\n')


def _verify(data,u,plan_pin):
    """Verify the entire transcript before reading the reference register."""
    out = BytesIO()
    expected,limits = produce(BytesIO(data['stream']),out,u,plan_pin)
    require(out.getvalue()==data['masks'] and
            pack(expected)==pack(original._parse(data['completion'])))
    def verified(*_):
        return limits,expected['closed_groups']
    previous = applied.base._audit_transcript(data,u,verified)
    return previous,limits


SIGNATURE = ('method','service','resource')
VIEWS = ('full','repeat','fields','missing','unobserved')


def _repeat_conflicts(data,u,inputs):
    # Only objects already admitted at previous closures contribute to the bit.
    # An operation ledger is never supplied to the estimator.
    conflicts = set()
    checked = set()

    class Inspect(observation.Tasks):
        def prepare(self,owner,items,bits):
            for entry in items:
                key,before = entry.query[:2]
                if key not in bits or inputs[key] is None:
                    continue
                _,service,resource = inputs[key]
                expected = any(x.service==service and x.query.resource==resource
                               for window in owner.windows.get(before,()) for x in window.last)
                checked.add(key)
                if expected != bits[key]:
                    conflicts.add(key)
            return super().prepare(owner,items,bits)

    out = BytesIO()
    observation.run(BytesIO(data['stream']),Output(out),u,task_type=Inspect)
    require(out.getvalue()==data['masks'])
    return checked,conflicts


def _views(data,registry,u):
    """The operation ledger is opened only after all masks have been replayed."""
    operations = {}
    for row in original._rows(data['operations']):
        matched.strict(row,matched.FIELDS | set(SIGNATURE))
        key = matched.opaque(row['request'])
        require(key in registry and key not in operations)
        require(all(type(row[k]) is type(registry[key][k]) and row[k]==registry[key][k]
                    for k in matched.FIELDS))
        require(row['method'] in ('GET','POST'))
        operations[key] = (row['method'],matched.ns(row['service']),matched.ns(row['resource']))
    stream = BytesIO(data['stream'])
    inputs,views,restorations = {},{},set()
    checks = Counter(verified=0,conflict=0,no_record=0,no_input=0,uncheckable=0)
    for line,end in zip(stream,stream,strict=True):
        resources = {r['request']:r['resource'] for r in original._parse(end).get('resources',[])}
        restorations.update(resources)
        group = original._parse(line)
        for row in group['calls']:
            key = row['request']
            views[key] = ('full' if 'resource' in row else 'repeat' if 'repeated' in row
                          else 'fields' if 'method' in row else 'missing')
            sig = operations.get(key)
            if sig is None:
                checks['no_record'] += 1
            elif (group['at']!=registry[key]['at'] or resources.get(key,sig[2])!=sig[2] or
                  any(row[k]!=registry[key][k] for k in matched.FIELDS-{'at'}) or
                  any(k in row and row[k]!=v for k,v in zip(SIGNATURE,sig,strict=True))):
                checks['conflict'] += 1
                sig = None
            else:
                checks['verified'] += 1
            inputs[key] = sig
    if 'repeat' in views.values():
        checked,conflicts = _repeat_conflicts(data,u,inputs)
        for key in conflicts:
            inputs[key] = None
        checks['verified'] -= len(conflicts)
        checks['conflict'] += len(conflicts)
        # A retired task may have no reconstructible observation window.
        for key,view in views.items():
            if view=='repeat' and inputs[key] is not None and key not in checked:
                inputs[key] = None
                checks['verified'] -= 1
                checks['uncheckable'] += 1
    # A false service record could affect all downstream answers in its scope.
    # Do not certify any transcript that lacks corroboration for such a record.
    require(all(inputs.get(k) is not None for k in restorations))
    checks['no_input'] = len(registry.keys()-views.keys())
    require(sum(checks.values())==len(registry))
    return inputs,views,dict(checks,resource_records=len(restorations))


def audit(plan_raw, data):
    """The exact plan bytes must match the early commitment in COMPLETION."""
    plan = original._parse(plan_raw)
    validate(plan)
    u = plan['uncertainty_ns']
    live = plan['clock']=='original'
    previous,limits = _verify(data,u,sha256(plan_raw).hexdigest())
    main,joined = old._registry(data,previous,limits,u,live)
    signatures,views,checks = _views(data,joined[0],u)
    visibility = prior._visibility(views,main,limits,*joined,u,live)
    paired = prior._pairs(plan,signatures,limits,*joined)
    if checks['conflict'] or checks['uncheckable'] or checks['no_record'] or checks['no_input']:
        main['numeric_thresholds_met'] = None
    episodes = episodes170.summarize(data,u,live)
    return dict(profile=PIN,clock=plan['clock'],uncertainty_ns=u,**main,**paired,
                episodes=episodes,visibility=visibility,operation_checks=checks,
                provenance_verified=False,corporate_validation=None,
                full_numeric_thresholds=None,readiness=None)


def review(plan_path,pin,job_path,job_pin,*paths):
    raw = original._pinned(plan_path,pin)
    plan = original._parse(raw)
    validate(plan)
    job = original._parse(original._pinned(job_path,job_pin))
    matched.strict(job,set(FILES)|{'uncertainty_ns','profile'})
    require(job['profile']==PIN and matched.ns(job['uncertainty_ns'])==plan['uncertainty_ns'])
    data = {k:original._pinned(p,job[k]) for k,p in zip(FILES,paths,strict=True)}
    return audit(raw,data)


def main(argv):
    try:
        if len(argv)==4 and argv[0]=='--observe':
            observe(sys.stdin.buffer,sys.stdout.buffer,int(argv[1]),argv[2],Path(argv[3]))
            return 0
        if len(argv)!=len(FILES)+4:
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
