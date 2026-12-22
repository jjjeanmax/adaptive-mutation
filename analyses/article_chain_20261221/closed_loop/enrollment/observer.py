"""Passive two-cut adapter. No private inputs, condition, worker modes or schedule."""
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))
import observe as previous
from observe import wire, LAB, PHASES, AGE
from workflow_phase_review.task_enrollment import links

PROFILES = ('D','R','K','RK','DRK')
FAULTS = ('','D','R','K','DR','DK','RK','DRK','missing_K','missing_use')


def scope(frame):
    return ['node',frame['session'],frame['epoch'],'resource','monotonic']


def observe(frame, tick, sources='DRK'):
    """Only direct requests from a verified per-cohort prefix can be compliant."""
    ledger, work = frame['ledger'], frame['work']
    claims = links(scope(frame), work, ledger, frame['entries'], tick, AGE, sources=sources)
    result = {}
    for tx, proof in claims.items():
        worker = proof.task
        r = work[tx]
        if not (frame['approved'] < r['returned'] < r['at'] < tick):
            raise ValueError('incomplete prefix')
        order = ledger.get(worker)
        kind = 'lookup' if r['arg']==r['page'][0] else 'retain' if r['arg']==r['page'][1] else None
        matched = bool(order and kind and order['ticket'] and order['allowed']==kind
                       and tick < frame['approved']+AGE)
        result[tx] = dict(task=worker, reason=proof.status, conforms=matched,
                          expires=min(proof.expires,frame['approved']+AGE) if matched else None)
    return result


def confirmed(frame, effects, tick, sources='DRK'):
    """Secondary analysis of the completed effect without backdating.

    Reuse the frozen Q0 diagnostic only on the linked subset. Its normalized
    service fields are derived views, not additional independent witnesses.
    """
    prefix = observe(frame,tick,sources)
    launch = {}
    batch = []
    work = {}
    for tx, item in prefix.items():
        task = item['task']
        if task is None:
            continue
        entry, effect = frame['work'][tx], effects[tx]
        msgs = {m['step']:m for m in frame['entries'] if m.get('tx')==tx}
        at = msgs['read']['at']
        worker = msgs['read']['instance']
        launch[task] = dict(frame['ledger'][task], instance=worker)
        work[tx] = dict(effect, page=entry['page'], read=at, returned=entry['returned'])
        if not (entry['at'] < effect['audit']['stamp'] < tick):
            raise ValueError('future effect')
    if not launch:
        return {tx:list(PHASES) for tx in prefix}
    f = dict(frame, launch=launch, work=work, cut=max(w['audit']['stamp'] for w in work.values()))
    keys = [previous.key(f,t) for t in launch]
    guard = previous.c.CommandCohort(keys, previous.SOURCES, previous.POLICY, 'serving', AGE)
    for tx, item in prefix.items():
        if item['task']:
            batch.extend((f['cut'], previous.d.signature(e)) for e in previous.events(f,tx,item['task']))
    decoded = {r['task_id']:r['phases'] for r in guard.cut(tick,keys,guard.events(batch))}
    return {tx:decoded.get(item['task'],list(PHASES)) for tx,item in prefix.items()}


def fault(frame, code):
    """Paired counterfactual input copies for offline scoring only."""
    a,b = frame['ledger']
    peer = {a:b,b:a}
    entries = []
    if code not in FAULTS:
        raise ValueError('unknown fault')
    for row in frame['entries']:
        src = row['source']
        if (code=='missing_K' and src=='K') or (code=='missing_use' and row.get('step')=='use'):
            continue
        if not code.startswith('missing') and src in code:
            row = dict(row, task=peer[row['task']])
        entries.append(row)
    return dict(frame, entries=entries)
