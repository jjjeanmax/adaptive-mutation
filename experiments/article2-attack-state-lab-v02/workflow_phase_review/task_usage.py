"""Measure corrections against a prior order and the actual committed version.

Only the exercised two-column interpretation is emitted. It never certifies
incident attribution or authorizes a change to the protected infrastructure.
"""
from hashlib import sha256

from .evaluate import names, natural, require
from .relation import PHASES
from .task_fields import locate
from .task_product import ROLES


SOURCES = ('grant', 'reader', 'executor', 'store')
ID = ('session','task','version','operation')
BASE = {*ID,'nonce','seq','local_ns'}
EXTRA = (set(('pairs','active')), {'op','resource','parts','data','sha256'},
         {'part','records'}, {'part','records'})
ROLE = {'none':'q0', 'id':'q3', 'value':'q5'}


def empty():
    return dict(valid=False, draft=None, applied=None, corrected=None,
                draft_only=list(ROLES), committed=list(ROLES), cautious=list(ROLES),
                phases=list(PHASES), automatic_defender_action_authorized=False)


def classify(raw, records, pairs, current):
    """Match the actual byte values, keeping each slot bound to its original column."""
    require(type(records) is list and len(records)==2 and all(
        type(item) is dict and item.keys()=={'slot','draft','applied'} for item in records)
        and names([item['slot'] for item in records]), 'invalid committed fields')
    require(type(pairs) is list and len(pairs)==2 and all(type(p) is list and len(p)==2
            and all(map(natural,p)) for p in pairs) and sorted(pairs[0]+pairs[1])==[0,1,2,3]
            and natural(current) and current<2, 'invalid order')
    roles, positions = [], []
    for field in ('draft','applied'):
        values = [r[field] for r in records]
        where = locate(raw,values)
        positions.append(tuple(values.index(raw[16*where[col]+col:16*where[col]+col+4].hex())
                               for col in (0,12)))
        rows = [where[0],where[12]]
        require(all(rows[i] in (pairs[0][i],pairs[1][i]) for i in (0,1)), 'unexpected row')
        different = [i for i in (0,1) if rows[i]!=pairs[current][i]]
        require(len(different)<2, 'both columns changed')
        roles.append(('id','value')[different[0]] if different else 'none')
    require(positions[0]==positions[1], 'column identity changed')
    return tuple(roles)


def observe(identity, part, frames, tick, ttl):
    try:
        require(type(identity) is dict and identity.keys()==set(ID) and natural(identity['version'])
                and identity['version']>0 and names([identity[k] for k in ('session','task','operation')])
                and natural(part) and part in (1,2) and natural(tick) and natural(ttl)
                and len(frames)==4, 'invalid observation')
        previous, replies, nonces = 0, [], set()
        for row, peer, fields in zip(frames,SOURCES,EXTRA):
            require(row.keys()=={'sent_ns','arrived_ns','reply','peer'} and row['peer']==peer
                    and natural(row['sent_ns']) and natural(row['arrived_ns'])
                    and previous<=row['sent_ns']<=row['arrived_ns']<tick<row['sent_ns']+ttl,
                    'unavailable or stale observation')
            body = row['reply']
            require(body.keys()==BASE|fields and natural(body['version']) and natural(body['seq'])
                    and body['seq']>0 and natural(body['local_ns'])
                    and all(body[k]==v for k,v in identity.items())
                    and names([body['nonce']]) and body['nonce'] not in nonces, 'unbound stage')
            nonces.add(body['nonce'])
            previous = row['arrived_ns']
            replies.append(body)
        order, page, sent, stored = replies
        require(page['op']=='deliver' and page['resource']=='file' and natural(page['parts'])
                and natural(sent['part']) and natural(stored['part'])
                and page['parts']==part==sent['part']==stored['part']
                and type(page['data']) is str and len(page['data'])==128, 'wrong resource cut')
        raw = bytes.fromhex(page['data'])
        require(sha256(raw).hexdigest()==page['sha256'] and sent['records']==stored['records'],
                'unconfirmed application')
        draft, final = classify(raw,stored['records'],order['pairs'],order['active'])
        # Correction cannot turn one unexpected column into proof about a different one.
        require(final==draft or final=='none', 'new deviation after preparation')
        return dict(empty(), valid=True, draft=draft, applied=final, corrected=draft!=final,
                    draft_only=[ROLE[draft]], committed=[ROLE[final]],
                    cautious=list(ROLES) if final=='none' else ['q0', ROLE[final]])
    except (AttributeError, KeyError, TypeError, ValueError):
        return empty()
