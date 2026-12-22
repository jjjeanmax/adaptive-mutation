"""Cross-check a live receiver snapshot with a continuous two-operation event history."""
from .evaluate import natural, require
from .relation import PHASES


def _fresh(packet, tick, ttl):
    return (natural(packet['sent_ns']) and natural(packet['arrived_ns'])
            and packet['sent_ns'] <= packet['arrived_ns'] < tick < packet['arrived_ns'] + ttl)


def _identity(reply):
    return (type(reply['version']) is int and reply['version'] > 0
            and all(isinstance(reply[k], str) and reply[k] for k in
                    ('session', 'task', 'operation', 'root', 'nonce')))


def event_location(opens, history, proof, tick, ttl):
    """Return no evidence for a missing batch. No routing plan or directory snapshot is read."""
    try:
        p = proof['reply']
        part = p['part']
        require(type(part) is int and part in (1,2) and len(history)==part and len(opens)==2,
                'missing receiver epoch')
        require(natural(tick) and natural(ttl) and ttl>0 and proof['peer']=='worker'
                and p['op']=='page' and _fresh(proof, tick, ttl) and _identity(p),'invalid worker')
        handles = {}
        nonces = {p['nonce']}
        for call in opens:
            r = call['reply']
            require(call['peer']=='sink' and r['op']=='open' and natural(r['ino']) and r['ino']>0
                    and _fresh(call, tick, ttl) and _identity(r) and r['nonce'] not in nonces
                    and natural(r['dev']) and r['operation'] not in handles,'invalid open')
            nonces.add(r['nonce'])
            handles[r['operation']] = (r['dev'],r['ino'])
        require(len(set(handles.values()))==2 and p['operation'] in handles
                and any(all(call['reply'][k]==p[k] for k in ('operation','root','task','session','version'))
                        for call in opens),'ambiguous open')
        first,second = (r['reply'] for r in opens)
        require(first['session']==second['session']==p['session'] and first['version']==second['version']==p['version']
                and first['task']!=second['task'] and first['root']!=second['root'],'crossed jobs')
        before = max(r['arrived_ns'] for r in opens)
        state, cookies = {},set()
        for i,packet in enumerate(history):
            r = packet['reply']
            require(packet['peer']=='events' and r['op']=='drain' and natural(r['seq']) and r['seq']>0
                    and before<=packet['sent_ns']<=packet['arrived_ns']<=proof['sent_ns']
                    and _fresh(packet, tick, ttl) and isinstance(r['nonce'], str)
                    and r['nonce'] and r['nonce'] not in nonces
                    and r['seq']%3==i+1 and (not i or r['seq']==history[i-1]['reply']['seq']+1),
                    'stale or missing batch')
            before = packet['arrived_ns']
            nonces.add(r['nonce'])
            require(type(r['events']) is list, 'missing event list')
            changed = set()
            for item in r['events']:
                op = item['operation']
                dest = item['current']
                cookie = item['cookie']
                require(op in handles and op not in changed and natural(item['dev']) and natural(item['ino'])
                        and handles[op]==(item['dev'],item['ino']) and dest in ('local','review')
                        and item['previous']==state.get(op) and dest!=state.get(op)
                        and natural(cookie) and ((i==0 and cookie==0) or (i>0 and cookie>0 and cookie not in cookies)),
                        'unbound move')
                changed.add(op)
                cookies.add(cookie)
                state[op] = dest
            require(state.keys()==handles.keys(),'incomplete first packet')
        return state[p['operation']]
    except (AttributeError,IndexError,KeyError,TypeError,ValueError):
        return None


def _decide(pair, directory, *, snapshot, events_only):
    options = list(pair) if isinstance(pair, (list, tuple)) else []
    if not (len(options) == 2 and options[0] == 'q0' and options[1] in PHASES[1:]):
        return dict(phases=list(PHASES), reason='invalid_mechanism', actionable=False)
    if directory in ('local', 'review'):
        candidate = [options[0 if directory == 'local' else 1]]
        if events_only:
            return dict(phases=candidate, reason='events_only', actionable=False)
        if (isinstance(snapshot, dict) and snapshot.get('reason') == 'observed_object'
                and snapshot.get('phases') == candidate):
            return dict(phases=candidate, reason='agreed', actionable=False)
    return dict(phases=options, reason='insufficient_or_conflicting', actionable=False)


def reconcile(pair, snapshot, directory):
    """Require both observations, even if a missing snapshot is passed as None."""
    return _decide(pair, directory, snapshot=snapshot, events_only=False)


def events_only_baseline(pair, directory):
    """Explicit one-channel diagnostic comparator, never a fallback for reconcile."""
    return _decide(pair, directory, snapshot=None, events_only=True)
