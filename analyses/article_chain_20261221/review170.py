"""Passive holder-side review with an independently committed matching plan.

python -E -B review170.py --observe U PLAN_SHA256 COMPLETION < INPUT > MASKS
python -E -B review170.py PLAN PLAN_SHA256 JOB JOB_SHA256 INPUT COMPLETION MASKS RECEIPTS REGISTRY INTERVALS APPLICATIONS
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
import observe170 as observation
import review161 as base
from review161 import HERE, LAB, Output, applied, digest, original, pack, require
from assure151 import clock

FILES = base.FILES
PIN = 'da87bffad57fb8e02ba2896d93c91b27e7371de56d694b66971bfbc8f29b7fed'


def profile():
    """Verify all 161 dependencies plus this observer, engine and reviewer."""
    require('_phase_inline' not in sys.modules and base.profile()==base.PIN)
    added = ('observe170','review161','matched163','episodes170')
    lab = ('recovery','visible','visible_ready','continuity','bridge')
    paths = [HERE/(name+'.py') for name in added]+[LAB/f'phase_request_{k}.py' for k in lab]
    for path in paths:
        require(Path(sys.modules[path.stem].__file__).resolve()==path.resolve())
    hashes = {p.name:digest(p) for p in paths}
    path = HERE/'review170.py'
    require(Path(__file__).resolve()==path.resolve())
    src = path.read_bytes().replace(b'\r\n',b'\n')
    token = f"\nPIN = '{PIN}'\n".encode('ascii')
    require(src.count(token)==1)
    hashes[path.name] = sha256(src.replace(token,b'\nPIN = None\n')).hexdigest()
    return sha256(pack(dict(inherited=base.PIN, added=hashes))).hexdigest()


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


def _registry(data,previous,limits,u,live):
    """Use the verified assignment objects directly, including reduced ones."""
    masks,receipts,roster,spans = (original._rows(data[f]) for f in original.FILES)
    answers = {r['request']:r for r in original._join(masks,receipts)}
    registry = {r['request']:r for r in roster}
    apps = applied._applications(original._rows(data['applications']),answers,registry)
    index = clock._index(spans)
    margin = 2*u
    phases = {}
    for q,old in previous['phases'].items():
        cell = {k:old[k] for k in ('n','right','excluded','unverified')}
        phases[q] = dict(cell,**dict.fromkeys((*applied.STATUSES,'timely_applied'),0 if live else None))
    counts = dict.fromkeys(('missing_record','missing_applied','missing_use_low','missing_use_high',
                            'arrival_order_uncertain','application_order_uncertain'),0 if live else None)
    if live:
        for key,row in registry.items():
            app = apps.get(key,{})
            counts['missing_record'] += int(not app)
            for k in applied.TIMES:
                counts['missing_'+k] += int(app.get(k) is None)
            ans = answers.get(key)
            if not ans or not ans['bound'] or any(ans[k]!=row[k] for k in clock.COMMON):
                continue
            arrival,t = ans['arrival'],app.get('applied')
            if arrival is not None:
                counts['arrival_order_uncertain'] += int(row['at']+margin>=arrival)
                counts['application_order_uncertain'] += int(t is not None and arrival+margin>=t)
            interval = clock._resolve(index,row,row['at'],margin)
            if interval is None:
                continue
            q,end = interval
            proof, = limits[key]
            state,_ = applied.timing(row['at'],arrival,t,app.get('use_low'),app.get('use_high'),
                                     (row['finish'],end,proof.expires,row['valid_until']),margin)
            if state=='before' and row['at']+margin>=arrival:
                state = 'uncertain'
            cell = phases[f'q{q}']
            cell[state] += 1
            cell['timely_applied'] += int(state=='before' and ans['mask']==1<<q)
        for q,cell in phases.items():
            require(sum(cell[k] for k in applied.STATUSES)+cell['unverified']==cell['n'])
            require(cell['timely_applied']<=previous['phases'][q]['timely_with_lifetime'])
    complete = (live and previous['numeric_thresholds_met'] is not None and
                not any(v for k,v in counts.items() if k.startswith('missing_')))
    summary = dict(registry=previous['total'], phases=phases, timing=counts,
                   unknown=previous['unknown'], unverified=previous['unverified'],
                   groups_replayed=previous['groups_replayed'],
                   numeric_thresholds_met=applied._thresholds(phases,complete))
    return summary,(registry,index,answers,apps)


def _pairs(plan,data,limits,registry,index,answers,apps):
    u = plan['uncertainty_ns']
    live = plan['clock']=='original'
    inputs = {}
    stream = BytesIO(data['stream'])
    for line,_ in zip(stream,stream,strict=True):
        for row in original._parse(line)['calls']:
            key = row['request']
            # No invented GET, service or object for a reduced request.
            signature = (tuple(row[k] for k in ('method','service','resource'))
                         if row.keys()==observation.wire.CALL else None)
            inputs[key] = (signature,[x.expires for x in limits.get(key,())])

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
        cases[pair['case']].update(n=1,both_right=right,timely=int(reason=='timely'),
                                    excluded=int(reason=='excluded'))
    for cell in cells.values():
        require(sum(cell[k] for k in matched.REASONS)==cell['n'])
        if not live:
            for k in ('timely','late','timing_unknown'):
                cell[k] = None
    return dict(pairs=cells,cases=len(cases),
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
    main,joined = _registry(data,previous,limits,u,live)
    paired = _pairs(plan,data,limits,*joined)
    episodes = episodes170.summarize(data,u,live)
    return dict(profile=PIN,clock=plan['clock'],uncertainty_ns=u,**main,**paired,
                episodes=episodes,provenance_verified=False,corporate_validation=None,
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
