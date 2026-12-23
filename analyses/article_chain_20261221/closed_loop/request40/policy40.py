"""Teacher-defined roles only. No fault selection, trial plan, outcome or phase labels."""
from pathlib import Path
import sys

HERE40 = Path(__file__).resolve().parent
if not (HERE40/'live.py').exists():
    sys.path.insert(0,str(HERE40.parent/'binding37'/'direct'))
from live import AGE, ALL as OLD, PHASES, apply as previous_apply, decide as previous_decide
from live import natural, names, require, wire

EXTRA = ('missing_check','foreign_check','old_check','common_fault','bad_check','silent_pair')
MODES = OLD + EXTRA
CHANNELS = ('dispatch','descriptor','header','direct')


def request_plan(frame, baseline):
    """Same selective rule as check_need.route, with explicit fail-closed handling."""
    plans = []
    for job, result in zip(frame['rows'],baseline,strict=True):
        key = job['key']
        require(key == result['key'], 'task mismatch')
        service = job['service']
        votes = result['answers']
        pair = votes['open']
        code = None
        roles = list(PHASES)
        ask = False
        if len(pair)==2 and pair[0]=='q0' and pair[1] in PHASES[1:]:
            symbols = {tuple(pair):'?', (pair[0],):'0', (pair[1],):'1'}
            code = ''.join(symbols[tuple(votes[n])] for n in CHANNELS)
            roles = pair
            if code.count('?') > 1:
                ask = True
            elif code[3] == '?':
                ask = len(set(code[:3])) != 1
                if not ask:
                    roles = [pair[int(code[0])]]
            else:
                ask = len(set(code[:3])) == 1 or ('?' in code and len(set(code)-{'?'}) != 1)
                if not ask:
                    roles = votes['direct']
        plans.append(dict(key=key,ticket=service['selected'],pair=pair,blind=roles,
                          start=service['started'],ask=ask,code=code))
    return plans


def decide(frame, begin, cut):
    results = previous_decide(frame,begin,cut)
    for result, plan in zip(results,request_plan(frame,results),strict=True):
        result['answers']['blind'] = plan['blind']
    return results


def apply(packet, key, begin, stamp):
    answers = previous_apply(packet,key,begin,stamp)
    return answers if 'blind' in answers else dict(answers,blind=list(PHASES))


def resolve(plan, event, begin, first_cut, tick):
    """Use only the independent path's observed object identities, strictly before tick."""
    if not begin < first_cut < tick < begin+AGE:
        return list(PHASES)
    if not plan['ask'] or event is None:
        return plan['blind']
    try:
        posted,available,proof = event
        require(set(proof)=={'key','ticket','armed','written','handled','objects','actual'},'fields')
        require(proof['key']==plan['key'] and proof['ticket']==plan['ticket'],'different assignment')
        pair = proof['objects']
        require(type(pair) is list and len(pair)==2 and names(pair) and proof['actual'] in pair,
                'unrelated destination')
        stamps = posted,available,proof['armed'],proof['written'],proof['handled']
        require(all(natural(t) for t in stamps)
                and begin < proof['armed'] < plan['start'] <= proof['written'] < first_cut
                and first_cut < posted <= proof['handled'] <= available < tick
                and proof['written'] <= proof['handled'], 'invalid evidence time')
        return [plan['pair'][pair.index(proof['actual'])]]
    except (ValueError,TypeError,KeyError,IndexError):
        return plan['blind']


def complete(plans, events, begin, first_cut, tick):
    return [dict(key=p['key'],roles=resolve(p,e,begin,first_cut,tick))
            for p,e in zip(plans,events,strict=True)]


def consume(packet, key, begin, stamp):
    if begin < packet['tick'] <= packet['issued'] <= stamp < begin+AGE:
        answers = [r['roles'] for r in packet['results'] if r['key']==key]
        if len(answers)==1:
            return answers[0]
    return list(PHASES)
