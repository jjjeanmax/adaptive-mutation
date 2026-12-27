"""Passive prefix audit. No client roles, future labels or current status as inputs."""
from collections import Counter
from itertools import groupby
import json
from pathlib import Path
import sys
from unittest.mock import patch

import live249
import score246 as s
from score246 import check
from phase_request_handler_history import CATALOG, handler

archive = s.a.ARCH.m


def initial():
    # Inspect the values supplied by the unchanged harness, without running a job.
    with patch.object(live249, 'Receiver') as constructor:
        live249.observer(None, None, None)
    assignments, shared = constructor.call_args.args[-2:]
    check(len(assignments) == 2 and assignments[0] == assignments[1] == shared)
    return len(set(assignments))


def inputs(rec):
    """Use only previously delivered replies at each cut. Keys always local."""
    replies = [(round(item['time_s'] * 1e9), item['actual_response_binding']['request_id'])
               for item in rec['clients']]
    check(replies == sorted(replies, key=lambda x:x[0]))
    seen, index = {}, 0
    history = [[], []]
    tokens, live = {}, {}
    observations = []
    for cut, batch in groupby(archive.incoming(rec), lambda r:r[0]):
        calls = list(batch)
        while index < len(replies) and replies[index][0] < cut:
            at, token = replies[index]
            check(token not in seen and token in tokens)
            seen[token] = at
            index += 1
        for _, (token, before, key, method), _ in calls:
            entry = live.get(before)
            linked = entry is not None and entry[1] in seen
            choices = (entry[0],) if linked else (0,1)
            kind = handler(method, key[1])
            # Narrow equality is additional to the 249 view. Never use a key's value.
            counts = []
            matches = []
            for line in history:
                broad, narrow = 0, []
                for item, site, prev_kind, path, verb, code, alias in line:
                    if item not in seen or code!=200 or method!=verb or site!=key[0] or kind!=prev_kind:
                        continue
                    broad += 1
                    if path==key[1]:
                        narrow.append((tokens[item],cut-seen[item],alias in live))
                counts.append(broad)
                matches.append(narrow)
            other = []
            if linked and not matches[entry[0]]:
                other = matches[1-entry[0]]
            observations.append(dict(token=token,cut=cut,choices=choices,
                catalog=kind==CATALOG,broad=all(counts),prior=sum(map(len,matches)),
                cross=other[0] if len(other)==1 else None))
        # Close only after all forecasts for the current timestamp. Aliases
        # are chained as recorded by the server, not by client role.
        for _, (token, before, key, method), (after, status) in calls:
            lane, issued = live.pop(before, (len(live),token))
            check(lane in (0,1) and after not in live and token not in tokens)
            live[after] = lane,issued if after==before else token
            tokens[token] = len(tokens)
            history[lane].append((token,key[0],handler(method,key[1]),key[1],method,status,after))
    return observations


def audit(root):
    count, sample = Counter(), []
    saved = s.sealed()['records']
    for i,rec in enumerate(archive.source(root)):
        rows = inputs(rec)
        refs = s.reference(rec)
        times = {c['actual_response_binding']['request_id']: round(c['time_s']*1e9)
                 for c in rec['clients']}
        masks = [z[0] for z in s.cap.unpack(saved[f'r08b/{i}/clean'])]
        check(len(rows)==len(refs)==len(masks))
        for row,ref,mask in zip(rows,refs,masks,strict=True):
            count['positions'] += 1
            if row['catalog'] and row['cross'] is not None:
                j,age,_ = row['cross']
                q = ref[3]
                count[f'q{q}'] += 1
                count['over_250ms'] += int(age>250_000_000)
                count['reversed_routine'] += int(ref[2]=='legit' and refs[j][3]==3)
                count['edge'] += int(ref[5])
                count['ambiguous_034'] += int(mask==25)
                count['ambiguous_034_q0'] += int(mask==25 and q==0)
        pairs,_ = s.groups(refs)
        for q,left,right,_ in pairs:
            if q!=3:
                continue
            a,b = rows[left],rows[right]
            check(a['catalog'] and b['catalog'] and a['broad'] and b['broad'])
            check(not a['prior'] and b['prior']==1)
            check(all(times[r['token']]==r['cut'] for r in (a,b)))
            pos,age,still_live = b['cross']
            check(pos==left and not still_live and age>250_000_000)
            # Audit only. A key created by the same batch was not a prior fact.
            entries = archive.incoming(rec)
            at,(_,before,_,_),_ = entries[left]
            new_here = sum(t==at and prior!=after and after==before
                           for t,(_,prior,_,_),(after,_) in entries)
            check(new_here==len(a['choices'])-1)
            check(not (masks[left]==1 and masks[right]==8))
            sample.append(dict(candidates=[len(a['choices']),len(b['choices'])],
                               created_same_group=new_here,prior_reply_age_ns=age))
    check(count['positions']==6088 and len(sample)==3)
    return dict(assignment_values=initial(),pairs=sample,conditional_catalog=count,
                independent_purpose=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2)
    print(json.dumps(audit(Path(sys.argv[1])),indent=2,sort_keys=True))
