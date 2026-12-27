"""Offline observer with separate submission and execution records. See HOLDER240.md."""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import sys

import review239 as previous
from review239 import HERE, LAB, model, ident, num, require, pack, digest, unpack, pinned
from guard240 import Session


def code_paths():
    return [*previous.code_paths(), HERE/'judge240.py', HERE/'observe240.py',
            HERE/'review240.py', HERE/'guard240.py', LAB/'phase_request_attempt_history.py']


def profile():
    sources = {}
    for p in code_paths():
        if p.suffix=='.py' and p.stem in sys.modules:
            require(Path(sys.modules[p.stem].__file__).resolve()==p.resolve())
        require(not p.is_symlink())
        sources[p.name] = digest(p.read_bytes().replace(b'\r\n',b'\n'))
    return digest(pack(sources))


def capture(source, sink, clock, u, plan_pin):
    """Emit and flush each group before reading its completion or another input."""
    require(clock in ('original','replay') and re.fullmatch('[a-f0-9]{64}',plan_pin))
    num(u)
    started = profile()
    sessions, limits = {}, {}
    observations, predictions = sha256(), sha256()
    n = 0
    for raw in source:
        observations.update(raw)
        row = unpack(raw)
        require(type(row) is dict)
        key = ident(row['session'])
        if key not in sessions:
            sessions[key] = Session(key,u,model(),original=clock=='original')
        results = sessions[key].feed(row)
        if results:
            block = b''.join(map(pack,results))
            require(sink.write(block)==len(block))
            sink.flush()
            predictions.update(block)
            n += len(results)
    require(n and all(s.pending is None for s in sessions.values()))
    diagnostics = Counter()
    for s in sessions.values():
        diagnostics.update(s.diagnostics)
        limits.update(s.valid_until)
    require(profile()==started)
    seal = dict(profile=started,clock=clock,uncertainty_ns=u,plan=plan_pin,
                input=observations.hexdigest(),answers=predictions.hexdigest(),
                sessions=len(sessions),requests=n, gaps=sum(s.gap for s in sessions.values()),
                conflicts=sum(s.conflicts for s in sessions.values()),
                ends=sum(len(s.ended) for s in sessions.values()),
                sources=dict(diagnostics),
                unused_markers=sum(len(s.assigned)+len(s.received) for s in sessions.values()))
    return pack(seal), limits


def observe(source, sink, receipt, clock, u, plan_pin):
    require(not receipt.exists())
    raw,_ = capture(source,sink,clock,u,plan_pin)
    with receipt.open('xb') as stream:
        stream.write(raw)
    return digest(raw)


def review(plan_path,plan_pin,receipt,receipt_pin,observations,answers,truth,truth_pin,
           applications,apps_pin):
    # Only the clock and uncertainty are visible during independent reproduction.
    seal = pinned(receipt,receipt_pin)
    ticket = unpack(seal)
    sink = BytesIO()
    with observations.open('rb') as source:
        reproduced,limits = capture(source,sink,ticket['clock'],ticket['uncertainty_ns'],plan_pin)
    require(reproduced==seal and sink.getvalue()==answers.read_bytes())
    forecasts = [unpack(line) for line in sink.getvalue().splitlines()]
    import judge240 as judge
    require(profile()==ticket['profile'])
    plan = unpack(pinned(plan_path,plan_pin))
    require(plan['profile']==ticket['profile'] and plan['clock']==ticket['clock']
            and num(plan['uncertainty_ns'])==ticket['uncertainty_ns'])
    plan.pop('profile')
    reference = unpack(pinned(truth,truth_pin))
    uses = unpack(pinned(applications,apps_pin))
    result = judge.audit(plan,forecasts,reference,uses,valid_until=limits)
    result['capture'] = {k:ticket[k] for k in
                         ('profile','requests','sessions','gaps','conflicts','ends','unused_markers','sources')}
    result['reproduced'] = True
    if ticket['conflicts'] or ticket['gaps'] or ticket['unused_markers']:
        result['numeric_thresholds_met'] = None
        result['autonomous_thresholds_met'] = None
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command',required=True)
    commands.add_parser('profile')
    observe_cmd = commands.add_parser('observe')
    observe_cmd.add_argument('clock',choices=('original','replay'))
    observe_cmd.add_argument('uncertainty_ns',type=int)
    observe_cmd.add_argument('plan_pin')
    observe_cmd.add_argument('receipt',type=Path)
    review_cmd = commands.add_parser('review')
    keys = ('plan','plan_pin','receipt','receipt_pin','observations','answers',
            'truth','truth_pin','applications','apps_pin')
    for key in keys:
        review_cmd.add_argument(key,type=str if key.endswith('_pin') else Path)
    args = parser.parse_args()
    if args.command=='profile':
        print(profile())
    elif args.command=='observe':
        print(observe(sys.stdin.buffer,sys.stdout.buffer,args.receipt,
                      args.clock,args.uncertainty_ns,args.plan_pin),file=sys.stderr)
    else:
        sys.stdout.buffer.write(pack(review(*(getattr(args,k) for k in keys))))


if __name__=='__main__':
    try:
        main()
    except (ValueError,TypeError,KeyError,IndexError,OverflowError,OSError,RecursionError):
        sys.exit('Incomplete, invalid or inconsistent holder records.')
