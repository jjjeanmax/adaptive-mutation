"""What reached a second recipient before the decision? Synthetic purpose bounds."""
from hashlib import sha256
from .evaluate import natural
from .relation import PHASES
from .task_product import recognize, ROLES


def widths(source, products, grant):
    if (type(grant['mirror']) is not bool or not natural(grant['width'])
            or grant['width'] not in (4,16) or grant['primary']==grant['second']
            or type(products) is not list or not 1<=len(products)<=2):
        raise ValueError('bad scope')
    observed = {}
    for address, raw in products:
        if address in observed or address not in (grant['primary'],grant['second']):
            raise ValueError('recipient mismatch')
        w, = recognize(source,[raw])
        if w not in (4,16):
            raise ValueError('unknown product')
        observed[address] = w
    if observed.get(grant['primary'])!=grant['width']:
        raise ValueError('primary mismatch')
    return observed


def supported(approved, address, width):
    return width==approved['width'] and (address==approved['primary']
                                      or (address==approved['second'] and approved['mirror']))


def decide(identity, grant, prefix, tick, ttl):
    """No use mode, program name, phase inventory, output from other policies or private role."""
    result = dict(valid=False, deviation=None, second=None, immediate=list(ROLES),
                  cautious=list(ROLES), count=list(ROLES), phases=list(PHASES),
                  automatic_defender_action_authorized=False)
    try:
        if (len(prefix)!=2 or not natural(tick) or not natural(ttl)
                or set(identity)!={'session','task','operation','version','resource'}
                or identity['resource']!='file' or not natural(identity['version'])
                or identity['version'] not in (1,2) or not natural(grant['version'])
                or not all(grant[k]==v for k,v in identity.items())
                or not all(type(grant[k]) is str and grant[k] for k in
                           ('primary','second','slot','session','task','operation'))):
            return result
        prev = grant['registered_ns']
        if not natural(prev) or tick >= prev+ttl:
            return result
        seen, observations = set(), []
        for i,(read,delivery) in enumerate(prefix,1):
            for row, channel in ((read,'reader'),(delivery,'open')):
                r = row['reply']
                if (row['peer']!=channel or not natural(row['sent_ns']) or not natural(row['arrived_ns'])
                        or not prev<=row['sent_ns']<=row['arrived_ns']<tick
                        or not natural(r['version']) or any(r[k]!=v for k,v in identity.items())
                        or type(r['nonce']) is not str or not r['nonce'] or r['nonce'] in seen):
                    return result
                seen.add(r['nonce'])
                prev = row['arrived_ns']
            a,b = read['reply'],delivery['reply']
            raw = bytes.fromhex(a['data'])
            if (a['op']!='deliver' or not natural(a['parts']) or a['parts']!=i or not natural(b['part'])
                    or b['part']!=i or b['slot']!=grant['slot'] or sha256(raw).hexdigest()!=a['sha256']):
                return result
            observations.append(widths(raw,b['products'],grant))
        if observations[0]!=observations[1]:
            return result
        second = observations[0].get(grant['second'])
        if grant['mirror'] and second is None:
            return result
        changed = second is not None and not supported(grant,grant['second'],second)
        role = {None:'q0',4:'q3',16:'q5'}[second]
        result.update(valid=True, deviation=changed, second=second, count=[role],
                      immediate=[role if changed else 'q0'], cautious=[role] if changed else list(ROLES))
    except (TypeError, ValueError, KeyError):
        pass
    return result


def last_part(policy, result, source, products, grant):
    """Only for the isolated fixture. The filter gets the third part at use, after forecasts."""
    if policy=='open':
        return products
    if policy=='filter':
        observed = widths(source,products,grant)
        return [pair for pair in products if supported(grant,pair[0],observed[pair[0]])]
    if policy not in ('count','deviation'):
        raise ValueError('unknown policy')
    if not result['valid']:
        return []
    keep = result['second'] is None if policy=='count' else not result['deviation']
    return products if keep else []
