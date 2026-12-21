"""Passive field attribution for the three synthetic file roles only."""
from hashlib import sha256
from .evaluate import names, natural, require
from .relation import PHASES
from .task_product import ROLES


def locate(data, products):
    """Match against every row and both possible fields. Reject duplicate values."""
    require(type(data) is bytes and len(data)==64 and names(products) and len(products)==2,
            'invalid product shape')
    positions = {}
    for value in products:
        matches = [(r, column) for r in range(4) for column in (0,12)
                   if data[16*r+column:16*r+column+4].hex() == value]
        require(len(matches)==1, 'ambiguous origin')
        row, column = matches[0]
        require(column not in positions, 'repeated column')
        positions[column] = row
    return positions


def permit(values):
    require(type(values) is list and len(values)==2 and all(natural(x) for x in values)
            and values[0]<values[1]<4, 'invalid row permission')
    return values


def keep(data, products, allowed):
    positions = locate(data, products)
    approved = {data[16*r+c:16*r+c+4].hex() for c,r in positions.items() if r in permit(allowed)}
    return [value for value in products if value in approved]


def decision(key, grant, prefix, tick, ttl):
    result = dict(valid=False, deviation=None, size=list(ROLES), positions=list(ROLES),
                  immediate=list(ROLES), cautious=list(ROLES), phases=list(PHASES),
                  automatic_defender_action_authorized=False)
    try:
        require(set(key)=={'operation','task','session','version'} and natural(key['version'])
                and key['version'] in (1,2) and names([key[k] for k in ('session','task','operation')])
                and len(prefix)==2 and natural(tick) and natural(ttl), 'invalid task')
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

        allowed = permit(checked(grant,'grant')['allowed'])
        fields = []
        for i,(read,delivery) in enumerate(prefix,1):
            page = checked(read,'reader')
            dest = checked(delivery,'open')
            raw = bytes.fromhex(page['data'])
            require(page['op']=='deliver' and page['resource']=='file' and natural(page['parts'])
                    and natural(dest['part']) and page['parts']==dest['part']==i
                    and sha256(raw).hexdigest()==page['sha256'], 'incorrect page')
            fields.append(locate(raw,dest['stored']))
        require(fields[0]==fields[1], 'inconsistent observed positions')
        ident, value = fields[0][0], fields[0][12]
        outside = [q for q, r in [('q3',ident), ('q5',value)] if r not in allowed]
        require(len(outside)<2 and (outside or ident==value), 'outside fixture support')
        result.update(valid=True, deviation=bool(outside), size=['q0'],
                      positions=['q3','q5'] if ident!=value else list(ROLES),
                      immediate=outside or ['q0'], cautious=outside or list(ROLES))
    except (ValueError, KeyError, TypeError):
        pass
    return result
