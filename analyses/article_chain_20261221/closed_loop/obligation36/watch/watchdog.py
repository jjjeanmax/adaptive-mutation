"""Only published observations are available to these passive exercise rules."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE/'adapter.py').exists() else HERE.parent))
from adapter import AGE, PHASES, wire, evaluate

MODES = ('normal', 'loss', 'noise', 'collision')
METHODS = ('agreed', 'event', 'size', 'both')


def empty():
    return {m:list(PHASES) for m in METHODS}


def score(key, row, begin, tick, *, exercise=False):
    base = evaluate(key, row, begin, tick, AGE, exercise=exercise)
    result = {m:base['open'] for m in METHODS}
    if exercise is not True:
        return result
    result['agreed'] = base['agreed']
    if len(base['ticket']) != 1 or len(base['open']) != 2:
        return result
    try:
        witness, service = row['witness'], row['service']
        changed, sizes = witness['changed'], witness['sizes']
        if (witness['key'] != key or witness['ticket'] != service['ticket']
                or any(type(witness[t]) is not int for t in ('armed', 'seen'))
                or not service['seen'] <= witness['armed'] <= witness['seen'] < tick
                or type(sizes) is not dict or set(sizes) != set(row['roster'].values())
                or any(type(n) is not int or n < 0 for n in sizes.values())
                or type(changed) is not list or len(set(changed)) != len(changed)
                or not set(changed) <= sizes.keys()):
            return result
        width = len(wire([key[3], service['ticket'], service['work']['product']]))
        matches = [c for c,n in sizes.items() if n == width]
        def prediction(cell):
            return [base['open'][int(cell != row['order']['cell'])]]
        if len(changed) == 1:
            result['event'] = prediction(changed[0])
        if len(matches) == 1:
            size = prediction(matches[0])
            result['size'] = size
            if matches[0] in changed or (not changed and size == base['agreed']):
                result['both'] = size
    except (TypeError, KeyError, ValueError):
        pass
    return result


def decide(rows, begin, tick):
    return [score(r['key'], r, begin, tick, exercise=True) for r in rows]


def usable(packet, key, begin, stamp):
    if packet['key'] == key and begin < packet['tick'] <= packet['issued'] <= stamp < begin+AGE:
        return packet['answers']
    return empty()
