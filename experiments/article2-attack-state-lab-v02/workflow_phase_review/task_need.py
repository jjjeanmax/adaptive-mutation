"""Passive need and reservation check. Only closed exercises interpret divergence as a phase."""
from .task_effect import stamp
from .task_verified_use import effective_data, estimate as prior, still_current as current
from .evaluate import natural, require


def read_evidence(data, need, tick):
    doc = data['assignment']
    require(type(need) is dict and set(need) == {'at','plan','hold'}
            and natural(need['at']) and data['arrived'] <= need['at'] < tick, 'read_clock')
    votes = []
    for field in ('plan', 'hold'):
        item = need[field]
        if item is None:
            continue
        required = {'key','part','path','accounts','at'}
        required.update(('stock',) if field == 'plan' else ('account','units','revoked'))
        if (type(item) is not dict or set(item) != required
                or any(stamp(doc[k]) != stamp(item[k]) for k in ('key','part','path','accounts'))
                or not natural(item['at']) or not data['begin'] <= item['at'] < doc['at']):
            continue
        if field == 'plan':
            rows = item['stock']
            if (type(rows) is not list or len(rows) != 2 or not all(
                    type(r) is list and len(r) == 3 and type(r[0]) is str and
                    natural(r[1]) and natural(r[2]) for r in rows)
                    or {r[0] for r in rows} != set(doc['accounts'])):
                continue
            choices = [a for a, avail, target in rows if avail < target]
            if len(choices) == 1:
                votes.append(choices[0])
        else:
            require(item['revoked'] is False, 'hold_withdrawn')
            if item['account'] in doc['accounts'] and natural(item['units']) and item['units'] > 0:
                votes.append(item['account'])
    return votes


def confirmed(data, review, effect, need, tick):
    raw = effective_data(data, review, effect, tick)
    require(effect['at'] <= need['at'] <= review['at'], 'reading_order')
    votes = read_evidence(data, need, tick) + [review['doc']['allowed']]
    winner, = [a for a in raw['assignment']['accounts'] if votes.count(a) >= 2]
    return dict(raw, assignment=dict(raw['assignment'],allowed=winner))


def estimate(data, review, effect, need, tick, *, exercise=False):
    default = prior(data,review,effect,tick)
    if default['reason'] != 'purpose_not_established':
        return default
    try:
        raw = confirmed(data,review,effect,need,tick)
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        return dict(default, reason='no_consensus')
    if exercise is not True:
        return default
    touched = {a for a,n in effect['effects'] if n}
    if not touched:
        return dict(default,reason='zero_effect')
    ok = touched == {raw['assignment']['allowed']}
    return dict(default,phases=['q0' if ok else default['phases'][1]],
                reason='agreed' if ok else 'other')


def usable(data, review, effect, need, answer, received, last, final_need, use):
    """Only recorded exercise outputs, no lease beyond the read."""
    try:
        tick = answer['tick']
        baseline = prior(data, review, effect, tick, exercise=True)
        return (len(answer['phases']) == 1
                and stamp(answer) == stamp(estimate(data,review,effect,need,tick,exercise=True))
                and current(data,review,effect,baseline,received,last,use)
                and natural(final_need['at']) and received <= final_need['at'] <= last['at'] < use
                and stamp(dict(need,at=final_need['at'])) == stamp(final_need))
    except (ValueError,TypeError,KeyError,IndexError,AttributeError):
        return False
