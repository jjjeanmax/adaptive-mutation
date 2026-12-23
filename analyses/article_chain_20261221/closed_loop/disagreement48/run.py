"""New allocation on the same instrument. The direct voter does not read estimates."""
from pathlib import Path
from types import SimpleNamespace
from contrast26.run import isolated
from ledger48 import run, observer, audit
from reservation import monitor

BASE = Path(__file__).resolve().parent
PLAN = run.old.digest((BASE/'PLAN.md').read_bytes().replace(b'\r\n',b'\n'))
ARMS = {'phase':'ledger_phase','observable':'ledger_direct'}


def pins():
    own = {p.relative_to(BASE.parent).as_posix():run.old.digest(
        p.read_bytes().replace(b'\r\n',b'\n')) for p in (BASE/'run.py', BASE/'PLAN.md')}
    return dict(run.pins(), **own)


def estimate(who, window, tick):
    policy, seed, records, ledger = window
    if policy == 'static':
        return observer.estimate(who,window,tick)
    if policy in ARMS:
        standard = (ARMS[policy],seed,records,ledger)
        return dict(observer.estimate(who,standard,tick),policy=policy)
    # A missing statement uses the original order-only decision. A malformed
    # statement is an observation failure, never permission to apply a change.
    if ledger is not None:
        try:
            state, _, _, _ = monitor.check_inputs(who,records,tick)
            grant = records[0]['reply']['answer']['grant']
            target = records[1]['reply']['answer']['target']
            short = observer.shortage(ledger,target)
            if (state in ('match','different') and short is not None and
                    (grant==target) != (short==target)):
                # Neither source alone may narrow the two possible roles.
                order = records[0]
                empty = dict(order,reply=dict(order['reply'],answer=dict(grant=None)))
                revised = (policy,seed,[empty,*records[1:]],None)
                answer = observer.estimate(who,revised,tick)
                return dict(answer,evidence='disagreement',reason='disagreement')
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            return dict(valid=False, phases=list(monitor.PHASES), mechanism=None,
                        dependency=None, reason='invalid', facts=None, selected='a0',
                        policy=policy, evidence='invalid')
    return observer.estimate(who,window,tick)


collect = isolated(run.collect,estimate=estimate)
execute = isolated(run.execute,PLAN=PLAN,pins=pins,collect=collect)
# Use the original audit with the same changes to the decision and pinned source.
load = isolated(audit.load,run=SimpleNamespace(PLAN=PLAN,pins=pins))
reconcile = isolated(audit.reconcile,observer=SimpleNamespace(
    view=observer.view, action=observer.action, estimate=estimate))
report = isolated(audit.report,load=load,reconcile=reconcile)
