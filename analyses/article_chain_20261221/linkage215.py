"""Passive request-link audit in the observed r08b cell of prefix214.

The two client returns are matched retrospectively, never fed to an estimator.
A response recorded on the client clock before B is a temporal prerequisite,
not evidence that B used A's result or that the observer had that information.
The schema checks make the missing-provenance conclusion archive-specific.
"""
from collections import Counter
from pathlib import Path
import sys

from prefix214 import CELL, old
from limits205 import HERE, LIMIT, check, digest, save

PREFIX = '88821c1ef9d249ccba79bee7e4304a25821f2797407759f0e39f77f65e4a843a'
COMMON = set('event_id occurred_s received_s request_id server_session_after_id '
             'server_session_before_id server_session_id session_binding_status '
             'session_quality source target_scope_id'.split())
EXTRA = {'auth': {'success'}, 'flow': {'bytes','downstream_request_id'},
         'http': set('bytes latency_ms method path status target'.split())}
CLIENT = set('actor actual_response_binding latency_ms status time_s'.split())
BINDING = set('prior_session_id request_id server_session_id'.split())
ROTATION = set('after_session_id before_session_id request_id target_scope_id time_s'.split())


def tick(seconds):
    return round(seconds * 1_000_000_000)


def order(stamp, anchor):
    a,b = tick(stamp),tick(anchor)
    return 'earlier' if a<b else 'tied' if a==b else 'later'


def validate(rec):
    clients = {}
    for entry in rec['clients']:
        check(entry.keys()==CLIENT)
        binding = entry['actual_response_binding']
        check(binding.keys()==BINDING)
        key = binding['request_id']
        check(key and key not in clients)
        clients[key] = entry
    for event in rec['events']:
        src = event['source']
        check(src in EXTRA and event.keys()==COMMON | EXTRA[src])
    for change in rec['public_session_rotations']:
        check(change.keys()==ROTATION)
    return clients


def earlier(http, current):
    lane = current['server_session_before_id']
    now = tick(current['received_s'])
    candidates = [e for e in http if lane and e['server_session_after_id']==lane
                  and 0<now-tick(e['received_s'])<=LIMIT]
    check(len(candidates)==1)
    return candidates[0]


def direct_events(events, keys):
    """Check both request columns, separately from any session history."""
    return [e for e in events if e['source'] in ('auth','flow')
            and (e['request_id'] in keys or e.get('downstream_request_id') in keys)]


def audit_pair(rec, clients, a, b):
    keys = {a['request_id'],b['request_id']}
    check(len(keys)==2 and keys<=clients.keys())
    left,right = clients[a['request_id']],clients[b['request_id']]
    check(left['actual_response_binding']['server_session_id'] ==
          b['server_session_before_id'] == right['actual_response_binding']['prior_session_id'])
    linked = direct_events(rec['events'],keys)
    changes = [r for r in rec['public_session_rotations'] if r['request_id'] in keys]
    stats = Counter(pairs=1, distinct_requests=1, client_returns_matched=2,
                    same_session_links=1, linked_rotations=len(changes))
    for src in ('auth','flow'):
        hits = [e for e in linked if e['source']==src]
        stats[src+'_linked'] = len(hits)
        stats[src+'_linked_before_B_received'] = sum(
            order(e['received_s'],b['received_s'])=='earlier' for e in hits)
    for name,anchor in [('B_occurred',b['occurred_s']), ('B_received',b['received_s'])]:
        relation = order(left['time_s'],anchor)
        for option in ('earlier','tied','later'):
            stats['client_A_vs_'+name+'_'+option] = int(relation==option)
    return stats


def report(root):
    check(digest(HERE/'prefix214.json')==PREFIX)
    counts = {name:Counter() for name in ('first_q1','q0','other_q1')}
    inventory = Counter()
    for rec in old.archives.m.source(root):
        clients = validate(rec)
        inventory.update(runs=1,clients=len(clients),rotations=len(rec['public_session_rotations']))
        inventory.update(e['source'] for e in rec['events'])
        raw = old.archives.m.incoming(rec)
        http = [e for e in rec['events'] if e['source']=='http' and
                e['target']!='peer' and e['received_s']<rec['observation_end_s']]
        check([row[1][0] for row in raw]==[e['request_id'] for e in http])
        trace = dict(old.descriptions(old.c.r.batches(raw),
                                      [row[1][2][1] for row in raw],
                                      [row[2][1] for row in raw]))
        refs = old.b.reference(rec)
        first = old.b.firsts(rec,refs)
        check(len(trace)==len(http)==len(refs))
        for j,row in enumerate(refs):
            if trace[j][1]!=CELL or row[3] not in (0,1):
                continue
            check(trace[j][2]==CELL)
            b = http[j]
            result = audit_pair(rec,clients,earlier(http,b),b)
            name = 'q0' if row[3]==0 else 'first_q1' if j in first else 'other_q1'
            counts[name].update(result)

    observed = Counter()
    for group in old.c.read('prefix214')['observed'].values():
        observed.update(group)
    expected = dict(first_q1=observed['first_q1'], q0=observed['q0'],
                    other_q1=observed['q1']-observed['first_q1'])
    for name,s in counts.items():
        check(s['pairs']==expected[name]>0)
        check(s['auth_linked']==s['flow_linked']==s['linked_rotations']==0)
        # No field in the checked schema certifies or refutes consumption of A.
        s.update(direct_input_links=0,use_confirmed=0,use_refuted=0,use_unknown=s['pairs'])
    return dict(archive=old.archives.m.PUBLIC_SHA,inventory=inventory,groups=counts,
                subset='observed q0 and q1 only, prefix214 cell, no synthetic controls',
                basis='client time_s versus B event times, ties are not strictly earlier',
                limitation='same session and temporal order do not establish use of A by B',
                client_record_received_by_observer_before_B=None,task_continuity=None,
                external_incidents=None,live_delivery=None,window_ns=LIMIT,
                pins={p.name:digest(p) for p in (Path(__file__),HERE/'prefix214.py',
                      HERE/'prefix214.json',HERE/'limits205.py',HERE/'measure138.py')})


if __name__=='__main__':
    save('linkage215',report(Path(sys.argv[1])),sys.argv[2:])
