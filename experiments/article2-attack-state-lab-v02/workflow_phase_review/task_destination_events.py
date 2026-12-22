"""Cross-check a live receiver snapshot with a continuous two-operation event history."""
from .evaluate import natural, require


def event_location(opens, history, proof, tick, ttl):
    """Return no evidence for a missing batch. No routing plan or directory snapshot is read."""
    try:
        p = proof['reply']
        part = p['part']
        require(type(part) is int and part in (1,2) and len(history)==part and len(opens)==2,
                'missing receiver epoch')
        require(natural(tick) and natural(ttl) and ttl>0 and proof['peer']=='worker'
                and p['op']=='page' and proof['sent_ns']<=proof['arrived_ns']<tick,'invalid worker')
        handles = {}
        for call in opens:
            r = call['reply']
            require(call['peer']=='sink' and r['op']=='open' and natural(r['ino']) and r['ino']>0
                    and natural(r['dev']) and r['operation'] not in handles,'invalid open')
            handles[r['operation']] = (r['dev'],r['ino'])
        require(len(set(handles.values()))==2 and p['operation'] in handles
                and any(all(call['reply'][k]==p[k] for k in ('operation','root','task','session','version'))
                        for call in opens),'ambiguous open')
        first,second = (r['reply'] for r in opens)
        require(first['session']==second['session']==p['session'] and first['version']==second['version']==p['version']
                and first['task']!=second['task'] and first['root']!=second['root'],'crossed jobs')
        before = max(r['arrived_ns'] for r in opens)
        state, nonces, cookies = {},set(),set()
        for i,packet in enumerate(history):
            r = packet['reply']
            require(packet['peer']=='events' and r['op']=='drain' and natural(r['seq']) and r['seq']>0
                    and before<=packet['sent_ns']<=packet['arrived_ns']<=proof['sent_ns']
                    and tick<packet['arrived_ns']+ttl and r['nonce'] not in nonces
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


def reconcile(pair, snapshot, directory):
    """Both observations are required. No single result authorizes a controller action."""
    options = list(pair)
    if len(options)==2 and options[0]=='q0' and directory in ('local','review'):
        candidate = [options[0 if directory=='local' else 1]]
        if snapshot is None or (snapshot['reason']=='observed_object' and snapshot['phases']==candidate):
            return dict(phases=candidate,reason='events_only' if snapshot is None else 'agreed',actionable=False)
    return dict(phases=options,reason='insufficient_or_conflicting',actionable=False)
