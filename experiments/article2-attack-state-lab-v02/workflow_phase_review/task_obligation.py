"""Passive conflict resolution using a pre-existing claim of the beneficiary.

No regime, experimental condition, grid or reference is an input. An open
obligation does not prove malicious intent or membership of an incident.
"""
from .evaluate import natural, require
from .task_department import (SCOPE, ERRORS, estimate as prior, resolve, unanimous,
                              usable as prior_usable)
from .task_effect import stamp


def beneficiary(data, debt, authority, review, tick):
    doc = data['assignment']
    require(type(debt) is dict and set(debt) == {'at', 'statement'}
            and natural(debt['at']) and authority['at'] <= debt['at'] <= review['at'] < tick,
            'read clock')
    row = debt['statement']
    require(type(row) is dict and set(row) == SCOPE | {'at', 'balances', 'cancelled'}
            and row['cancelled'] is False
            and all(stamp(row[k]) == stamp(doc[k]) for k in SCOPE)
            and natural(row['at'])
            and data['begin'] <= authority['register']['at'] < row['at'] < authority['request']['at'],
            'wrong obligation')
    values = row['balances']
    require(type(values) is list and len(values) == 2 and
            all(type(v) is list and len(v) == 3 and type(v[0]) is str
                and natural(v[1]) and natural(v[2]) and v[1] >= v[2] for v in values)
            and {v[0] for v in values} == set(doc['accounts']), 'invalid statement')
    outstanding, = [a for a, due, paid in values if due > paid]
    return outstanding


def decide(data, review, effect, need, authority, debt, tick, *, exercise=False):
    """Return all three answers at the same causal cut."""
    public = prior(data, review, effect, need, authority, tick)
    if exercise is not True:
        return public
    before = prior(data, review, effect, need, authority, tick, exercise=True)
    results = dict(answer=before, before=before['phases'], veto=before['phases'], public=public)
    if before['reason'] != 'registered':
        return results
    try:
        posted = resolve(data, authority, receipts=True)
        planned = unanimous(data, review, need, tick)
    except ERRORS:
        return results
    if planned == posted:
        return results
    results['veto'] = public['phases']
    try:
        intended = beneficiary(data, debt, authority, review, tick)
        changed = {a for a, units in effect['effects'] if units}
        chosen = 'q0' if changed == {intended} else public['phases'][1]
        answer = dict(public, phases=[chosen], reason='obligation')
    except ERRORS:
        answer = dict(public, reason='disputed')
    return dict(results, answer=answer)


def usable(data, result, received, last, final_need, final_auth, final_debt, use):
    """Recheck the recorded singleton and every source on which it relied."""
    try:
        review, effect = result['review'], result['effect']
        need, auth, debt = result['need'], result['authority'], result['debt']
        answer = result['reply']['answer']
        tick = answer['tick']
        before = prior(data, review, effect, need, auth, tick, exercise=True)
        if (len(answer['phases']) != 1
                or not natural(result['issued']) or not tick <= result['issued'] <= received
                or not prior_usable(data, review, effect, need, auth, before, received,
                                    last, final_need, final_auth, use)
                or stamp(result['reply']) != stamp(decide(data, review, effect, need, auth,
                                                          debt, tick, exercise=True))):
            return False
        if answer['reason'] == 'obligation':
            beneficiary(data, final_debt, final_auth, last, use)
            return stamp(final_debt['statement']) == stamp(debt['statement'])
        return True
    except ERRORS:
        return False
