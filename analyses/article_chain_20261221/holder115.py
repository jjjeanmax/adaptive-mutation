"""Isolated observer and holder CLIs. No real-data claims or access to remote services."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import external105 as ex

VERSION = 'external115/1'
MODES = ('agree','confirm','separate','linked')


@contextmanager
def protocol():
    """CLI-scoped extension. Importing this module does not change legacy schemas."""
    ex.require(VERSION not in ex.CONTRACTS,'dedicated process required')
    ex.CONTRACTS[VERSION]=MODES
    try:
        yield
    finally:
        del ex.CONTRACTS[VERSION]


def fingerprints():
    import export105 as previous
    files = [Path(__file__),previous.LAB/'phase_returns.py',previous.LAB/'phase_linked_return.py',
             HERE/'matched114.py',HERE/'matched115.py',HERE/'intervals112.py']
    extra = {f.name:ex.digest(f.read_bytes().replace(b'\r\n',b'\n')) for f in files}
    base = previous.fingerprints('external107/1')
    return {m:ex.digest(ex.pack(dict(mode=m,base=base,extra=extra))) for m in MODES}


def checked(raw,pin):
    plan, ends = ex.decode_plan(raw,pin)
    ex.require(plan['version']==VERSION,'use the exact holder version')
    return plan,ends


@protocol()
def predict(raw,pin,data):
    import export105 as previous
    from phase_recheck import RecheckMonitor
    from phase_returns import ReturnMonitor
    from phase_linked_return import LinkedMonitor
    plan,ends = checked(raw,pin)
    ex.require(plan['models']==fingerprints(), 'algorithm drift')
    ex.require(data.endswith(b'\n') and ex.digest(data)==plan['observation_sha256'],'observation')
    packets=[]
    with previous.threadpool_limits(limits=1):
        engines = (previous.Monitor('agree'),RecheckMonitor('confirm'),ReturnMonitor(),LinkedMonitor())
        for line in data[:-1].split(b'\n'):
            row=ex.parse(line)
            ex._fields(row,'session task tick sources events final returns returns_available')
            ids=ex._key(row)
            t=ex._uint(row['tick'])
            ex.require(ids in ends and t<=ends[ids] and row['final'] is (t==ends[ids]),
                       'unplanned record')
            plain={k:v for k,v in row.items() if k not in ('returns','returns_available')}
            for engine,mode in zip(engines,MODES,strict=True):
                msg=engine.update(row if mode in ('linked','separate') else plain)
                ex.require(msg['mode']==mode,'wrong model')
                packets.append(msg)
    out=ex.pack(dict(version='predictions115/1',plan_sha256=pin,models=plan['models'],
                     observation_sha256=plan['observation_sha256'],rows=packets))
    ex.validate_answers(raw,pin,out,ex.digest(out))
    return out


@protocol()
def evaluate(raw,pin,answers,sealed,labels,labels_pin,receipts,receipts_pin,*roster):
    """Holder-only. No model or observation file is imported here."""
    import matched115
    import intervals112
    plan,ends=checked(raw,pin)
    origin,meta=ex._labels(plan,labels,labels_pin,pin,ends)
    # Keep raw descriptive groups intact and flag records that cannot establish
    # a confirmed interval for q1 through q5.
    no_positive=sum(
        m['activity']=='incident' and m['review']=='confirmed' and m['autonomy']=='autonomous'
        and not any(r['phase'] in (1,2,3,4,5) and
                    r['start_ns']+r['start_error_ns']<ref.end for r in ref.rows)
        for m,ref in meta.values())
    args=(raw,pin,answers,sealed,labels,labels_pin,receipts,receipts_pin)
    main=ex.score(*args)
    intervals=intervals112.score(*args)
    ex.require(len(roster) in (0,2),'paired inputs')
    paired=matched115.score(*args,*roster) if roster else None
    return dict(status='descriptive_only',origin=origin,version='holder115/1',
                confirmed_autonomous_tasks_without_positive_interval=no_positive,
                events=main,intervals=intervals,paired=paired)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    cli=parser.add_subparsers(dest='command',required=True)
    cli.add_parser('models')
    p=cli.add_parser('predict')
    for field in ('plan','pin','observations','output'):
        p.add_argument(field)
    h=cli.add_parser('score')
    for field in ('plan','answers','labels','receipts'):
        h.add_argument(field,type=Path)
        h.add_argument(field+'_sha')
    h.add_argument('--pairs',nargs=2,metavar=('ROSTER','ROSTER_SHA'))
    args=parser.parse_args()
    if args.command=='models':
        print(ex.pack(fingerprints()).decode('ascii'))
    elif args.command=='predict':
        output=predict(Path(args.plan).read_bytes(),args.pin,Path(args.observations).read_bytes())
        with Path(args.output).open('xb') as f:
            f.write(output)
        print(ex.digest(output))
    else:
        values=[]
        for name in ('plan','answers','labels','receipts'):
            values.extend((getattr(args,name).read_bytes(),getattr(args,name+'_sha')))
        if args.pairs:
            values.extend((Path(args.pairs[0]).read_bytes(),args.pairs[1]))
        print(ex.pack(evaluate(*values)).decode('ascii'))


if __name__=='__main__':
    main()
