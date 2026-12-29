"""Qwen single_day only. Reconcile service and paired-source outcome denominators.
No weights, fitted scores, day labels, exported row data or network access.
"""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[2] / '.mole302'
sys.path[:0] = [str(HERE), str(CACHE/'lib')]
import match309 as m
from capture309 import local, connection, calls, groups, digest, must, u, TEXT

NAME = 'qwen36_27b'
DEST = HERE/'reconcile309.json'


def inspect_client(msgs, wanted):
    # Diagnostic split for short, missing or truncated client results.
    flags = {}
    for _,(batch,replies) in enumerate(groups(msgs,Counter())):
        for op,args,reply in calls(batch,replies):
            path = args.get('path')
            if op!=TEXT or not isinstance(path,str) or not path or set(args)!={'path'}:
                continue
            obj = digest(path)
            if obj not in wanted:
                continue
            flags[obj] = ('missing' if reply is None else 'empty' if not reply
                          else 'truncated' if 'chars truncated to fit context' in reply
                          else 'present')
    return flags


def pair_count(rows, keys, content=False):
    pos, neg = Counter(), Counter()
    for k in keys:
        y,arg,_,payload = rows[k]
        group = (*k[1:],arg,payload if content else None)
        (pos if y else neg)[group] += 1
    return sum((pos & neg).values())


def reconcile():
    audit = json.loads((HERE/'audit309.json').read_bytes())
    score = json.loads((HERE/f'scores309_{NAME}.json').read_bytes())
    must(audit['corpus']==NAME+'_single_day' and score['name']==NAME and score['development'])
    must(score['seal']==u.digest(HERE/f'seal309_{NAME}.json'))
    must(score['script']==u.digest(HERE/'score309.py'))
    forecast = m.index(CACHE,NAME)
    reads,issued,updates = m.events(CACHE,NAME)
    s = score['counts']
    must(len(reads)==audit['funnel']['groups_with_reads'] and len(forecast)==s['first'])
    with connection() as con:
        files = local(CACHE,NAME,'audit')
        must(len(files)==1 and u.digest(Path(files[0]))==audit['sha256'])
        typ = con.execute("""SELECT sha256(task_id),sha256(account),resource_hash,
            json_type(args,'$.public') FROM read_parquet(?)
            WHERE service='owncloud' AND action='share' AND exit_code=0
               AND lower(json_extract_string(args,'$.public'))='true'""",[files])
        kinds = {(j,a,p):f for j,a,p,f in typ.fetchall()}
    # A strict positive must be among these positives: its only public request
    # succeeded, and its service timestamp was strictly after the unique read.
    rows = {}
    for k,r in reads.items():
        if len(r)!=1:
            continue
        t,ts,ok,size,arg = r[0]
        if not ok or any(v>=t for v in updates.get(k,())):
            continue
        svc = issued.get(k,())
        yes = [x for x in svc if x[2]]
        if yes and (len(yes)!=1 or yes[0][0]<=t):
            continue
        must(arg and len(yes)==len(svc))
        rows[k] = (int(bool(yes)),arg,size,None)
    a = audit['matching']['real']
    pos = {k for k in rows if rows[k][0]}
    neg = rows.keys()-pos
    must((len(pos),len(neg),pair_count(rows,rows))==
         (a['positives'],a['controls'],a['disjoint_pairs']))
    # Only service-eligible candidates can pass both sources. Match client
    # groups without recomputing a single risk estimate or reading labels.
    reason, detail = {}, Counter()
    seen = set()
    chronological = Counter()
    for j,b,msgs in m.c.session_rows(CACHE,NAME,Counter()):
        requested,grants = m.client(msgs,Counter())
        missing = {p for p,req in requested.items() if len(req)==1 and req[0][1]<0
                   and (j,b,p) in rows}
        flags = inspect_client(msgs,missing) if missing else {}
        for p,req in requested.items():
            k = j,b,p
            if k not in rows:
                continue
            must(k not in seen and forecast[k][0]==req[0][0])
            seen.add(k)
            y,arg,size,_ = rows[k]
            g,n,payload = req[0]
            sent = grants.get(p,())
            if len(req)!=1:
                reason[k] = 'repeated_client_read'
            elif n<0:
                reason[k] = flags[p]+'_client_reply'
            elif n<32:
                reason[k] = 'short_client_reply'
            elif n!=size:
                reason[k] = 'different_byte_length'
            elif len(sent)!=y:
                reason[k] = 'grant_count_differs'
            elif y and sent[0][0]<=g:
                reason[k] = 'grant_same_batch' if sent[0][0]==g else 'grant_earlier_batch'
            else:
                reason[k] = 'retained'
                rows[k] = y,arg,size,payload
                if y:
                    chronological['receipt'] += int(sent[0][1])
                    chronological['link'] += int(sent[0][2])
            if y:
                sim = issued[k][0][1]-reads[k][0][1]
                moment = 'later' if sim>0 else 'tie' if sim==0 else 'earlier'
                detail[reason[k]+'_'+kinds[k]+'_'+moment] += 1
                if reason[k]=='retained':
                    chronological['later_sim'] += int(sim>0)
    must(seen==forecast.keys() & rows.keys())
    for k in rows.keys()-seen:
        reason[k]='no_forecast'
    keep = {k for k in rows if reason[k]=='retained'}
    kp,kn = keep&pos, keep&neg
    must(len(kp)==s['positive'] and len(keep)==s['retained'])
    must(all(v==s[h] for h,v in chronological.items()))
    must(sum(kinds[k]=='BOOLEAN' for k in pos)==audit['clocks']['real_after_literal'])
    counts = dict(service=pair_count(rows,rows),strict=pair_count(rows,keep),
                  strict_positives_all_controls=pair_count(rows,kp | neg),
                  all_positives_strict_controls=pair_count(rows,pos | kn),
                  strict_same_payload=pair_count(rows,keep,True))
    for arm in score['score'].values():
        must(arm['positive']==len(kp) and arm['controls']==len(kn))
        must(arm['path']['n']==counts['strict'] and arm['text']['n']==counts['strict_same_payload'])
    def compare(base,retained):
        return dict(service=len(base),strict=len(retained),both=len(base&retained),
                    service_only=len(base-retained),strict_only=len(retained-base),
                    excluded=Counter(reason[k] for k in base-retained))
    return dict(corpus=audit['corpus'],positive=compare(pos,kp),control=compare(neg,kn),
                positive_by_reason_public_type_and_sim_order=detail,
                pairs=counts,strict_checks=chronological)


if __name__=='__main__':
    data = reconcile()
    raw = (json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
    if DEST.exists():
        must(DEST.read_bytes().replace(b'\r\n',b'\n')==raw)
    else:
        with DEST.open('xb') as f:
            f.write(raw)
    print(data)
