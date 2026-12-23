"""Passive use of two separately received object references in a paired exercise."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE if (HERE/'adapter.py').exists() else HERE.parent))
from adapter import AGE, PHASES, wire, CONDITIONS, RULES, decide as original
from workflow_phase_review.evaluate import natural, names, require
from workflow_phase_review.task_live_object import mechanism

STRESS = ('no_handle','bad_grant','bad_join','shared_grant')
ALL = (*CONDITIONS,*STRESS)
METHODS = (*RULES,'direct','cross')


def attribute(frame,begin,tick):
    """Match both live handles and tickets in one version. Size is not a label."""
    live = frame['live']
    require(natural(begin) and natural(tick) and begin < tick < begin+AGE, 'age')
    require(natural(live['armed']) and natural(live['seen']) and
            begin < live['armed'] <= live['seen'] < tick, 'observation')
    parents = live['grants']
    sends = live['writes']
    require(len(parents)==2 and len(sends)==4 and len(frame['rows'])==2, 'coverage')
    registry = {tx:(first,second) for tx,first,second in parents}
    lookup = {ticket:handle for ticket,handle in sends}
    tokens = [h for pair in registry.values() for h in pair]
    require(len(registry)==2 and len(lookup)==4 and names(tokens)
            and names(list(lookup)) and set(lookup.values())==set(tokens), 'collision')
    answers = {}
    seen = []
    for row in frame['rows']:
        key = row['key']
        service = row['service']
        selected = service['selected']
        pair = service['tickets']
        require(names(key) and len(key)==5 and service['key']==key and names(pair) and
                len(pair)==2 and selected in pair and all(natural(service[t]) for t in ('started','seen'))
                and live['armed'] < service['started'] <= service['seen'] < live['seen'], 'out of scope')
        seen.extend(pair)
        tx = key[3]
        grant = registry[tx]
        require(tx not in answers and {lookup[t] for t in pair}==set(grant), 'foreign object')
        q = mechanism(tx,service['work'])
        require(q in PHASES[1:], 'operation')
        answers[tx] = ['q0' if lookup[selected]==grant[0] else q]
    require(names(seen) and set(seen)==set(lookup), 'tickets')
    return answers


def calculate(frame,begin,tick,*,exercise=False):
    results = original(frame,begin,tick)
    try:
        by_tx = attribute(frame,begin,tick) if exercise is True else {}
    except (ValueError,TypeError,KeyError,IndexError,AttributeError):
        by_tx = {}
    for item in results:
        a = item['answers']
        if exercise is not True:
            for rule in RULES:
                a[rule] = a['open']
        possible = a['open']
        direct = by_tx.get(item['key'][3],possible)
        if len(possible)!=2 or not set(direct)<=set(possible):
            direct = possible
        a['direct'] = direct
        a['cross'] = direct if len(a['joint'])!=1 or direct==a['joint'] else possible
    return results


def decide(frame,begin,tick):
    return calculate(frame,begin,tick,exercise=True)


def apply(packet,key,begin,stamp):
    if begin < packet['tick'] <= packet['issued'] <= stamp < begin+AGE:
        matched = [x['answers'] for x in packet['results'] if x['key']==key]
        if len(matched)==1:
            return matched[0]
    return {m:list(PHASES) for m in METHODS}
