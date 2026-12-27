"""Two processes, one immutable observation profile. See HOLDER239.md."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import sys

from observe239 import HERE, LAB, Session, ident, model, num, require


ENGINES = """confirmed_span direct dispatch_tree early_history handler_history history
interrupted opening_line opening_scope order_bands origin paired path_model prior_transfer
queue_counts relative_span source_choice task_counts task_intake task_sources two_lines
unique_queue worker_history""".split()
FILES = ('model222.json','review239.py','observe239.py','judge239.py')


def code_paths():
    return [HERE/name for name in FILES]+[LAB/f'phase_request_{k}.py' for k in ENGINES]


def digest(raw):
    return sha256(raw).hexdigest()


def pack(data):
    return (json.dumps(data,sort_keys=True,allow_nan=False,separators=(',',':'))+'\n').encode()


def unique(items):
    result = dict(items)
    require(len(items)==len(result))
    return result


def reject(_):
    raise ValueError('non-integer value')


def unpack(raw):
    return json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_float=reject,
                      parse_constant=reject)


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
    for s in sessions.values():
        limits.update(s.valid_until)
    require(profile()==started)
    seal = dict(profile=started,clock=clock,uncertainty_ns=u,plan=plan_pin,
                input=observations.hexdigest(),answers=predictions.hexdigest(),
                sessions=len(sessions),requests=n, gaps=sum(s.gap for s in sessions.values()),
                conflicts=sum(s.conflicts for s in sessions.values()),
                ends=sum(len(s.ended) for s in sessions.values()),
                unused_markers=sum(len(s.origins) for s in sessions.values()))
    return pack(seal), limits


def observe(source, sink, receipt, clock, u, plan_pin):
    require(not receipt.exists())
    raw,_ = capture(source,sink,clock,u,plan_pin)
    with receipt.open('xb') as stream:
        stream.write(raw)
    return digest(raw)


def pinned(path, pin):
    raw = path.read_bytes()
    require(digest(raw)==pin)
    return raw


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
    import judge239 as judge
    require(profile()==ticket['profile'])
    plan = unpack(pinned(plan_path,plan_pin))
    require(plan['profile']==ticket['profile'] and plan['clock']==ticket['clock']
            and num(plan['uncertainty_ns'])==ticket['uncertainty_ns'])
    plan.pop('profile')
    reference = unpack(pinned(truth,truth_pin))
    uses = unpack(pinned(applications,apps_pin))
    result = judge.audit(plan,forecasts,reference,uses,valid_until=limits)
    result['capture'] = {k:ticket[k] for k in
                         ('profile','requests','sessions','gaps','conflicts','ends','unused_markers')}
    result['reproduced'] = True
    if ticket['conflicts'] or ticket['gaps'] or ticket['unused_markers']:
        result['numeric_thresholds_met'] = None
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
