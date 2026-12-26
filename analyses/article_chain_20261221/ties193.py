"""Audit only the existence and precision of passive independent order evidence."""
from collections import Counter
import json
from pathlib import Path
import sys
import score192 as prev


def audit(root):
    prev.check(prev.digest(prev.HERE/'sealed192.json')==prev.SEAL)
    doc = prev.read('sealed192')
    prev.check(doc['pins']==prev.model.pins())
    table, cut = prev.model.load_model()
    saved = prev.model.parent(root)
    counts, roles = Counter(), Counter()
    for i,rec in enumerate(prev.m.source(root)):
        raw = prev.m.incoming(rec)
        key = f'r08b/clean/{i}'
        cols = prev.confirm(saved[key],doc['records'][key],raw,'r08b',i,'clean',table,cut)
        refs = prev.reference(rec)
        time = {x['actual_response_binding']['request_id']:x['time_s'] for x in rec['clients']}
        events = {x['request_id']:x for x in rec['events'] if x['source']=='http'}
        affected = False
        for obs,ref,b,v in zip(raw,refs,cols[0],cols[prev.NAMES.index('code')],strict=True):
            bit = 1<<ref[3]
            if not (b & bit) or v & bit:
                continue
            rid = obs[1][0]
            before,after = ref[4],ref[3]
            ev,change = events[rid],rec['truth'][ref[7]]
            counts['additional_exclusions']+=1
            counts['all_clocks_equal']+=int(
                ev['occurred_s']==ev['received_s']==time[rid]==change['time_s'])
            counts['transition_without_join_or_sequence']+=int(
                set(change)=={'reason','time_s','state'})
            roles[f'q{before}>q{after}']+=1
            affected = True
        counts['affected_runs']+=affected
        counts['runs']+=1
    return dict(pinned=prev.SEAL,counts=counts,transitions=roles)


if __name__=='__main__':
    data = audit(Path(sys.argv[1]))
    prev.save('ties193',data,sys.argv[2:])
    print(data)
