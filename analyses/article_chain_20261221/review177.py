"""Passive holder-side review with an independently committed matching plan.

python -E -B review177.py --observe U PLAN_SHA256 COMPLETION < INPUT > MASKS
python -E -B review177.py PLAN PLAN_SHA256 JOB JOB_SHA256 INPUT COMPLETION MASKS RECEIPTS REGISTRY INTERVALS APPLICATIONS OPERATIONS
"""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import sys

import episodes170
import matched163 as matched
import observe177 as observation
import review170 as old
import review161 as base
from review161 import HERE, LAB, Output, applied, digest, original, pack, require
from assure151 import clock

FILES = (*base.FILES, 'operations')
PIN = 'e36e7e1e5d59b2f66b928a0e4dd32bcf864b300376e8d55144b74419e61c31e1'


def profile():
    """Verify all 170 dependencies plus this observer, engine and reviewer."""
    require('_phase_inline' not in sys.modules and old.profile()==old.PIN)
    added = ('observe177','review170')
    lab = ('schedule','projected','resilient','indexed')
    paths = [HERE/(name+'.py') for name in added]+[LAB/f'phase_request_{k}.py' for k in lab]
    for path in paths:
        require(Path(sys.modules[path.stem].__file__).resolve()==path.resolve())
    hashes = {p.name:digest(p) for p in paths}
    path = HERE/'review177.py'
    require(Path(__file__).resolve()==path.resolve())
    src = path.read_bytes().replace(b'\r\n',b'\n')
    token = f"\nPIN = '{PIN}'\n".encode('ascii')
    require(src.count(token)==1)
    hashes[path.name] = sha256(src.replace(token,b'\nPIN = None\n')).hexdigest()
    return sha256(pack(dict(inherited=old.PIN, added=hashes))).hexdigest()


def validate(plan):
    require(plan['profile']==PIN)
    # Reuse the fixed 163 schema and uniqueness checks, including task roles.
    matched.validate(dict(plan,profile=base.PIN))


def produce(source,target,u,plan_pin):
    """Only the opaque plan digest enters this stage, never the paired labels."""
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
    # A separate replay after unblinding. Use only visible, already closed
    # history to verify the current bit. Never restore earlier hidden fields.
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
    inputs,views = {},{}
    checks = Counter(verified=0,conflict=0,no_record=0,no_input=0,uncheckable=0)
    for line,_ in zip(stream,stream,strict=True):
        group = original._parse(line)
        for row in group['calls']:
            key = row['request']
            views[key] = ('full' if 'resource' in row else 'repeat' if 'repeated' in row
                          else 'fields' if 'method' in row else 'missing')
            sig = operations.get(key)
            if sig is None:
                checks['no_record'] += 1
            elif (group['at']!=registry[key]['at'] or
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
    checks['no_input'] = len(registry.keys()-views.keys())
    require(sum(checks.values())==len(registry))
    return inputs,views,dict(checks)


def _visibility(views,main,limits,registry,index,answers,apps,u,live):
    """Retain every registered operation, including missing intake and bad links."""
    cells = {v:dict(n=0,unresolved=0,unverified=0,right=0,ambiguous=0,excluded=0,
                    false_quiet=0,timely_applied=0 if live else None) for v in VIEWS}
    margin = 2*u
    for key,row in registry.items():
        cell = cells[views.get(key,'unobserved')]
        cell['n'] += 1
        interval = clock._resolve(index,row,row['at'],margin)
        if interval is None:
            cell['unresolved'] += 1
            continue
        q,end = interval
        ans = answers.get(key)
        if not ans or not ans['bound'] or any(ans[k]!=row[k] for k in clock.COMMON):
            cell['unverified'] += 1
            continue
        if not ans['mask'] & (1<<q):
            cell['excluded'] += 1
            cell['false_quiet'] += int(q!=0 and ans['mask']==1)
        elif ans['mask'] != 1<<q:
            cell['ambiguous'] += 1
        else:
            cell['right'] += 1
            if live and ans['arrival'] is not None and row['at']+margin < ans['arrival']:
                app = apps.get(key,{})
                proof, = limits[key]
                state,_ = applied.timing(row['at'],ans['arrival'],app.get('applied'),
                     app.get('use_low'),app.get('use_high'),
                     (row['finish'],end,proof.expires,row['valid_until']),margin)
                cell['timely_applied'] += int(state=='before')
    for cell in cells.values():
        require(cell['n']==sum(cell[k] for k in
                ('unresolved','unverified','right','excluded','ambiguous')))
    for k in ('unverified','right','excluded') + (('timely_applied',) if live else ()):
        require(sum(cell[k] for cell in cells.values())==sum(x[k] for x in main['phases'].values()))
    return cells


def _pairs(plan,signatures,limits,registry,index,answers,apps):
    u = plan['uncertainty_ns']
    live = plan['clock']=='original'
    inputs = {k:(sig,[x.expires for x in limits.get(k,())]) for k,sig in signatures.items()}

    labels = ('all','unresolved',*(f'q{i}' for i in range(1,6)))
    cells = {g:dict(n=0,both_right=0,**dict.fromkeys(matched.REASONS,0)) for g in labels}
    cases = defaultdict(Counter)
    for pair in plan['pairs']:
        q,reason = matched.assess(pair,registry,index,inputs,answers,apps,u,live)
        if reason=='timely' and any(pair[s]['at']+2*u>=answers[pair[s]['request']]['arrival']
                                    for s in matched.SIDES):
            reason = 'timing_unknown'
        right = int(reason in ('timely','late','timing_unknown','replay'))
        for label in ('all','unresolved' if q is None else f'q{q}'):
            cell = cells[label]
            cell['n'] += 1
            cell['both_right'] += right
            cell[reason] += 1
        case = cases[pair['case']]
        case.update(n=1,both_right=right)
        case[reason] += 1
    for cell in cells.values():
        require(sum(cell[k] for k in matched.REASONS)==cell['n'])
        if not live:
            for k in ('timely','late','timing_unknown'):
                cell[k] = None
    # Unlinked distributions, never the case name or its order in the plan.
    counts = [dict(n=c['n'],both_right=c['both_right'],**{k:c[k] if live or
              k not in ('timely','late','timing_unknown') else None for k in matched.REASONS})
              for c in cases.values()]
    return dict(pairs=cells,cases=len(cases),case_results=sorted(counts,key=pack),
                cases_with_exclusions=sum(c['excluded']>0 for c in cases.values()),
                cases_all_right=sum(c['n']==c['both_right'] for c in cases.values()),
                cases_all_timely=sum(c['n']==c['timely'] for c in cases.values()) if live else None)


def audit(plan_raw, data):
    """The exact plan bytes must match the early commitment in COMPLETION."""
    plan = original._parse(plan_raw)
    validate(plan)
    u = plan['uncertainty_ns']
    live = plan['clock']=='original'
    previous,limits = _verify(data,u,sha256(plan_raw).hexdigest())
    main,joined = old._registry(data,previous,limits,u,live)
    signatures,views,checks = _views(data,joined[0],u)
    visibility = _visibility(views,main,limits,*joined,u,live)
    paired = _pairs(plan,signatures,limits,*joined)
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
