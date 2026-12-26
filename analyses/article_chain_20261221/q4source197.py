"""Post hoc availability check. Never a source of phase labels or predictions."""
from collections import Counter
from pathlib import Path
import sys
import predict197b as forecasts
from score197b import SEAL
from score197 import unpack, c, check, digest, saved, HERE, save


def evidence(root):
    check(digest(HERE/'sealed197b.json')==SEAL)
    archived = c.read('sealed197b')
    check(archived['pins']==forecasts.pins())
    links = Counter()
    cells = {mode:Counter() for mode in ('single','bursts')}
    for i,rec in enumerate(c.model.b.m.source(root)):
        events = rec['events']
        direct = [e for e in events if e['source']=='http' and e['target']!='peer']
        primary = {e['request_id']:e for e in direct}
        peers = {e['request_id']:e for e in events if e['source']=='http' and e['target']=='peer'}
        flows = [e for e in events if e['source']=='flow']
        check(len(primary)==len(direct))
        by_request = {}
        for e in flows:
            parent = primary[e['request_id']]
            child = peers[e['downstream_request_id']]
            t = parent['received_s']
            check(e['request_id'] not in by_request)
            by_request[e['request_id']]=e
            links.update(n=1, flow_earlier=int(e['received_s']<t),
                         flow_equal=int(e['received_s']==t),
                         peer_earlier=int(child['received_s']<t),
                         peer_equal=int(child['received_s']==t),
                         has_task=int(any('task' in k for k in e)),
                         has_zone=int(any('zone' in k for k in e)))
        rows = [e for e in direct if e['received_s'] < rec['observation_end_s']]
        refs = saved.reference(rec)
        check(len(rows)==len(refs))
        for mode,stat in cells.items():
            entry = archived['records'].pop(f'{mode}/{i}')
            a,b = (unpack({'masks':v},len(refs)) for v in entry['columns'])
            for e,ref,x,y in zip(rows,refs,a,b,strict=True):
                q = ref[3]
                linked = e['request_id'] in by_request
                early = linked and (peers[by_request[e['request_id']]['downstream_request_id']]
                                    ['received_s'] < e['received_s'])
                stat.update(early_peer=int(early),early_peer_q4=int(early and q==4),
                            early_peer_q0=int(early and q==0),
                            early_peer_vulnerable_q4=int(early and q==4 and x==16 and y!=16),
                            in_scope=1, linked=int(linked), q4=int(q==4),
                            linked_q4=int(linked and q==4),
                            linked_q0=int(linked and q==0),
                            depends_q4=int(q==4 and x!=y),
                            linked_depends_q4=int(linked and q==4 and x!=y),
                            vulnerable_q4=int(q==4 and x==16 and y!=16),
                            linked_vulnerable_q4=int(linked and q==4 and x==16 and y!=16))
    check(not archived['records'])
    check(all(cell['q4']==157 and cell['in_scope']==6088 for cell in cells.values()))
    return dict(observed=links,scheduled=cells,forecast=SEAL,post_hoc=True)


if __name__ == '__main__':
    save('q4source197',evidence(Path(sys.argv[1])),sys.argv[2:])
