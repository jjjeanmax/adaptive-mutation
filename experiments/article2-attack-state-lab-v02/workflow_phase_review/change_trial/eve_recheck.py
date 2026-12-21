"""Two fresh observations after an inconclusive check. Never overwrite the earlier decision."""
from itertools import product
from random import Random
import sys

from . import eve_probe as p
from ..evaluate import natural, names, require

PLAN = 'a041b04f00ea29099a3ec73f7a91b3e10999180b'
MODES = ('both','no_work','no_right','foreign_right')


def schedule():
    rng = Random(212052)
    for block in range(10):
        cases = list(product(p.STAGES, MODES))
        rng.shuffle(cases)
        for stage, mode in cases:
            yield stage, mode, block % 2


def confirmed(client, prior, expected_nonce, answer, after, before):
    """Match the outstanding request against the authority channel and this exact operation."""
    if answer is None:
        return 'missing'
    old = prior['reply']
    req = dict(op='confirm', session=client.key[1], task=client.key[5], nonce=expected_nonce,
               ticket=old['ticket'], version=client.version, operation=client.token)
    if (not isinstance(answer, dict) or set(answer) != {'request','reply','sent_ns','arrived_ns'}
            or not isinstance(answer['reply'], dict) or not names([expected_nonce])
            or expected_nonce == old['nonce'] or answer['request'] != req
            or not natural(answer['request']['version'])):
        return 'mismatch'
    r = answer['reply']
    if (r.keys() != req.keys() | {'local_ns','seq','scope','revoked'}
            or not natural(r['seq']) or not natural(r['local_ns']) or type(r['revoked']) is not bool
            or r['scope'] != old['scope'] or r['scope'] != client.resource
            or not natural(r['version']) or any(r[k] != x for k,x in req.items())):
        return 'mismatch'
    sent, arrived = answer['sent_ns'], answer['arrived_ns']
    if not all(map(natural,(after,sent,arrived,before))) or not after <= sent <= arrived < before:
        return 'outside_window'
    if old['revoked']:
        return 'withdrawn' if r['revoked'] else 'reopening'
    return 'accepted'


def update(pair, client, mode, j, checks, grants, review, prediction, arrival):
    require(mode in MODES,'unknown channel condition')
    after = prediction['received_ns']
    check = checks[j]
    work, event = client.census('inspect', check['request']['nonce'],
                                None if mode=='no_work' else check, after_ns=after,
                                before_ns=arrival, source='service')
    if event:
        p.s.feed(pair['probe'],event,check['arrived_ns'])
    candidate = None if mode=='no_right' else grants[1-j if mode=='foreign_right' else j]
    right = confirmed(client,review,grants[j]['request']['nonce'],candidate,
                      check['arrived_ns'] if event else after,arrival)
    if right == 'accepted':
        evidence = p.v.review_event(client.key,candidate)
        for arm in ('strict','probe'):
            p.s.feed(pair[arm],evidence,arrival)
    return dict(work=work,right=right)


def decide(pair, tick):
    return {arm:pair[arm].decide(tick) for arm in ('strict','probe')}


def measure(pair, client, mode, j, checks, grants, review, prediction, now):
    arrival = now()
    sources = update(pair,client,mode,j,checks,grants,review,prediction,arrival)
    tick = now()
    wire = p.run.encode(decide(pair,tick))
    issued = now()
    decisions = p.run.parse(wire)
    return dict(sources=sources,available_ns=arrival,tick_ns=tick,issued_ns=issued,
                received_ns=now(),decisions=decisions)


def execute(folder, dmz, internal):
    p.execute(folder,dmz,internal,retry=sys.modules[__name__])
