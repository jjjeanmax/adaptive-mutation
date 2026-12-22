"""Passive diagnostic of observed consumption. No role, request mode or experiment clock features."""
from hashlib import sha256

from .evaluate import names, natural, require
from .relation import PHASES
from .task_usage import ID, BASE, ROLE


FIELDS = {'grant': {'pairs','active'}, 'reader': {'op','resource','parts','data','sha256'},
          'consumer': {'part','fingerprints'}}


def identify(raw, pairs, active, fingerprints):
    """Match both operands separately. Repeated bytes cannot prove their source."""
    require(type(raw) is bytes and len(raw)==64 and type(pairs) is list and len(pairs)==2
            and all(type(p) is list and len(p)==2 and all(map(natural,p)) for p in pairs)
            and sorted(pairs[0]+pairs[1])==[0,1,2,3] and natural(active) and active<2,
            'invalid allocation')
    catalog = {}
    for row in range(4):
        for col, offset in enumerate((0,12)):
            start = row*16+offset
            fp = sha256(raw[start:start+4]).hexdigest()
            catalog.setdefault(fp,[]).append((col,row))
    require(type(fingerprints) is list and len(fingerprints)==2 and all(
            isinstance(fp,str) and len(catalog.get(fp,()))==1 for fp in fingerprints),
            'unattributable operands')
    located = sorted(catalog[fp][0] for fp in fingerprints)
    require([c for c,_ in located]==[0,1] and all(row in (pairs[0][c],pairs[1][c])
            for c,row in located), 'unrecognized field position')
    changed = [c for c,row in located if row!=pairs[active][c]]
    require(len(changed)<=1, 'multiple departures outside the diagnostic domain')
    return ('id','value')[changed[0]] if changed else 'none'


def observe(identity, part, frames, tick, ttl):
    """Check all pages of one live operation. Host-local times are never compared across hosts."""
    out = dict(valid=False, deviation=None, conditional=None, phases=list(PHASES),
               automatic_defender_action_authorized=False)
    try:
        require(type(identity) is dict and identity.keys()==set(ID) and natural(identity['version'])
                and identity['version']>0 and names([identity[k] for k in ('session','task','operation')])
                and natural(part) and part in (1,2) and natural(tick) and natural(ttl)
                and len(frames)==1+2*part, 'invalid prefix')
        last, nonces, seq = 0, set(), {}
        def take(frame, source):
            nonlocal last
            require(frame.keys()=={'peer','reply','arrived_ns','sent_ns'} and frame['peer']==source
                    and natural(frame['sent_ns']) and natural(frame['arrived_ns'])
                    and last<=frame['sent_ns']<=frame['arrived_ns']<tick<frame['sent_ns']+ttl,
                    'bad source, order or freshness')
            b = frame['reply']
            require(b.keys()==BASE|FIELDS[source] and natural(b['version']) and natural(b['seq'])
                    and natural(b['local_ns']) and b['seq']>seq.get(source,0)
                    and all(b[k]==v for k,v in identity.items())
                    and names([b['nonce']]) and b['nonce'] not in nonces, 'unbound witness')
            last = frame['arrived_ns']
            nonces.add(b['nonce'])
            seq[source] = b['seq']
            return b
        order = take(frames[0],'grant')
        changes = set()
        for i in range(1,part+1):
            page = take(frames[2*i-1],'reader')
            audit = take(frames[2*i],'consumer')
            require(page['op']=='deliver' and page['resource']=='file'
                    and natural(page['parts']) and natural(audit['part'])
                    and page['parts']==i==audit['part']
                    and type(page['data']) is str and len(page['data'])==128, 'wrong cut')
            raw = bytes.fromhex(page['data'])
            require(sha256(raw).hexdigest()==page['sha256'], 'page digest mismatch')
            changes.add(identify(raw,order['pairs'],order['active'],audit['fingerprints']))
        require(len(changes)==1, 'inconsistent use')
        change = changes.pop()
        return dict(out,valid=True,deviation=change,conditional=ROLE[change])
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return out
