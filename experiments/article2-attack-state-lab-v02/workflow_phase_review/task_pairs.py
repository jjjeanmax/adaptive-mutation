"""Attribute proposed fields to a live work order before delivery, not to an actor."""
from hashlib import sha256

from .evaluate import names, natural, require
from .relation import PHASES
from .task_fields import locate
from .task_product import ROLES


def observe(key, part, grant, read, prepared, tick, ttl):
    """Only reply data and local receipt times. Never inspect executor instructions."""
    result = dict(valid=False, delta=None, marginal=list(ROLES), paired=list(ROLES),
                  immediate=list(ROLES), cautious=list(ROLES), phases=list(PHASES),
                  automatic_defender_action_authorized=False)
    try:
        require(set(key)=={'operation','task','session','version'} and natural(key['version'])
                and key['version'] in (1,2) and names([key[k] for k in ('session','task','operation')])
                and natural(part) and 1<=part<=3 and natural(tick) and natural(ttl), 'invalid task')
        prev = 0
        nonces = set()

        def checked(record, peer):
            nonlocal prev
            data = record['reply']
            require(record['peer']==peer and natural(data['version']) and
                    all(data[k]==v for k,v in key.items()) and names([data['nonce']])
                    and data['nonce'] not in nonces and natural(record['sent_ns'])
                    and natural(record['arrived_ns']) and prev<=record['sent_ns']<=record['arrived_ns']<tick
                    and tick < record['sent_ns']+ttl, 'invalid task record')
            prev = record['arrived_ns']
            nonces.add(data['nonce'])
            return data

        permission = checked(grant,'grant')
        pairs = permission['pairs']
        require(type(pairs) is list and len(pairs)==2 and
                all(type(p) is list and len(p)==2 and all(map(natural,p)) for p in pairs)
                and sorted(pairs[0]+pairs[1])==[0,1,2,3], 'invalid orders')
        page = checked(read,'reader')
        dest = checked(prepared,'executor')
        raw = bytes.fromhex(page['data'])
        require(page['op']=='deliver' and page['resource']=='file' and natural(page['parts'])
                and natural(dest['part']) and page['parts']==dest['part']==part
                and sha256(raw).hexdigest()==page['sha256'], 'incorrect page')
        pos = locate(raw,dest['products'])
        rows = [pos[0],pos[12]]
        require(all(r in (pairs[0][i],pairs[1][i]) for i,r in enumerate(rows)),
                'field outside both work orders')
        result.update(marginal=['q0'], paired=['q0'] if rows in pairs else ['q3','q5'])
        active = permission.get('active')
        if active is None:
            result.update(immediate=result['paired'])
            return result
        require(natural(active) and active<2, 'invalid selector')
        changes = [i for i in (0,1) if rows[i]!=pairs[active][i]]
        require(len(changes)<=1,'wholly different order')
        delta = ('id','value')[changes[0]] if changes else 'none'
        role = {'none':'q0','id':'q3','value':'q5'}[delta]
        result.update(valid=True, delta=delta, immediate=[role],
                      cautious=['q0',role] if changes else list(ROLES))
    except (AttributeError, ValueError, KeyError, TypeError):
        pass
    return result


def release(data, products, estimate):
    """Synthetic sinks only. Withhold on missing identity or unresolvable origins."""
    if not estimate['valid']:
        return {'whole':[], 'select':[]}
    delta = estimate['delta']
    if delta=='none':
        return {'whole':products, 'select':products}
    pos = locate(data,products)
    col = {'id':12, 'value':0}[delta]
    start = 16*pos[col]+col
    return {'whole':[], 'select':[data[start:start+4].hex()]}
