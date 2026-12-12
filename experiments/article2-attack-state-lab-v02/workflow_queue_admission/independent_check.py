"""Reconcile Q4 decisions by tracing individual tasks backwards through physical censuses."""
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
LIMIT = 18_000_000
PERIOD = 15_000_000


def check(ok, text):
    if not ok:
        raise ValueError(text)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def valid(value, code, token, depth, packet, sid, epoch):
    if not isinstance(value,list) or len(value) != 7:
        return False
    initial, stamp,rev = value[4:]
    return (value[:4] == [sid,epoch,code,token] and
            all(type(n) is int and n >= 0 for n in (initial,stamp,rev))
            and initial >= depth and stamp <= packet[3] and rev <= packet[2]
            and (rev < packet[2] or initial == depth))


def classify(reads,tick,sid,epoch):
    last = -1
    for i,packet in enumerate(reads):
        if packet[4] >= tick:
            break
        last = i
    if last < 0 or tick-reads[last][3] > LIMIT:
        return (0,0),(0,0)
    traced,extended = set(),set()
    for code,token,depth,attached in reads[last][6]:
        proof = None
        birth = None
        for i in range(last,-1,-1):
            p = reads[i]
            if p[4]-p[3] > LIMIT:
                break
            found = next((r for r in p[6] if r[1] == token), None)
            if found is None:
                break
            c,_,d,receipt = found
            check(code==c and d>=depth,'scope or depth chronology')
            depth=d
            if valid(receipt,code,token,depth,p,sid,epoch):
                check(proof is None or proof == receipt[4:],'conflicting admission in genuine source')
                proof = receipt[4:]
            if i==0:
                break
            prev = reads[i-1]
            if (p[4]-prev[3] > LIMIT or p[2]-prev[2] not in (0,1)
                    or prev[4]-prev[3] > LIMIT):
                break
            if all(row[1]!=token for row in prev[6]):
                check(p[2] == prev[2]+1, 'birth without revision')
                birth=depth
                if proof is not None:
                    check(proof[0]==birth and proof[2]==p[2] and prev[3]<=proof[1]<=p[3],
                          'admission disagrees with separately observed queue birth')
                break
        if birth == 3:
            traced.add(code)
            extended.add(code)
        if birth is None and proof is not None and proof[0]==3:
            extended.add(code)
    return tuple(int(c in traced) for c in ('A','B')),tuple(int(c in extended) for c in ('A','B'))


def audit_physical_births(d):
    """Audit the sidecar separately; this journal is never passed to classify."""
    cache={}
    previous=[{},{}]
    revision=[0,0]
    observed={}
    source_stamps={}
    service_intervals=defaultdict(list)
    attached=0
    for actor,rev,stamp,inventory in d['source_history']:
        check(revision[actor]+1==rev,'source census revision gap')
        revision[actor]=rev
        now={}
        for code,token,depth in inventory:
            check(type(depth) is int and depth>0 and token not in now,'invalid physical census')
            key=actor,token
            if token not in previous[actor]:
                check(key not in cache,'reused token in same study session')
                cache[key]=[d['sid'][actor],d['epoch'][actor],code,token,depth,stamp,rev]
            else:
                old_code,old_depth=previous[actor][token]
                check(code==old_code and depth<=old_depth,'physical inventory growth after admission')
            now[token]=code,depth
        for token in previous[actor].keys()-now.keys():
            receipt=cache[actor,token]
            if receipt[4]==3:
                service_intervals[actor,receipt[2]].append((receipt[5],stamp))
        observed[actor,rev]=now
        source_stamps[actor,rev]=stamp
        previous[actor]=now
    for _,actor,rev,stamp,ingress,_,rows in d['reads']:
        check(stamp<=ingress and source_stamps.get((actor,rev),0)<=stamp,'source clock chronology')
        physical=observed.get((actor,rev),{})
        check(len(physical)==len(rows),'delivered census truncated')
        for code,token,depth,receipt in rows:
            check(physical[token]==(code,depth) and receipt==cache[actor,token],
                  'proof did not arise at first physical appearance')
            check(valid(receipt,code,token,depth,[None,None,rev,stamp],d['sid'][actor],d['epoch'][actor]),
                  'inadmissible proof in genuine live series')
            attached+=1
    return len(cache),attached,service_intervals


def verify(folder):
    summary = json.loads((folder/'result.json').read_bytes())
    reg = HERE/'registration.json'
    check(digest(reg)==summary['registration_sha256'],'unregistered series')
    for file,h in json.loads(reg.read_bytes())['files'].items():
        check(digest(HERE/file)==h,'registration mismatch')
    matrices = defaultdict(Counter)
    neg,alarm,count,late,worst = (Counter() for _ in range(5))
    historical=Counter()
    recovery=defaultdict(Counter)
    remaining=defaultdict(Counter)
    for name,pin in summary['input_sha256'].items():
        raw=folder/name
        check(digest(raw)==pin,'capture hash mismatch')
        with gzip.open(raw,'rt',encoding='utf-8') as f:
            d=json.load(f)
        check(d['registration_sha256']==digest(reg),'unexpected registration in capture')
        admissions,attachments,service_intervals=audit_physical_births(d)
        historical['distinct_physical_admissions']+=admissions
        historical['delivered_attached_proofs_verified']+=attachments
        events={}
        for arr,actor,mode,t,emit,a,b,*status in d['events']:
            key=actor,mode,t
            check(mode in ('q3','q4') and key not in events and t<=emit<=arr, 'invalid live event')
            events[key]=a,b
            count[mode]+=1
            late[mode]+=int(arr-t>PERIOD)
            worst[mode]=max(worst[mode],arr-t)
        for actor in range(2):
            packets=[r for r in d['reads'] if r[1]==actor]
            calls=[r for r in d['calls'] if r[0]==actor and r[2]==3]
            marked=Counter()
            for idx in range(1,151):
                t=idx*PERIOD
                region = 'ordinary' if t<=1_530_000_000 else 'restored' if t>1_755_000_000 else 'silence'
                points=classify(packets,t,d['sid'][actor],d['epoch'][actor])
                for mode,pair in zip(('q3','q4'),points,strict=True):
                    check(pair==events[actor,mode,t],f'{mode} differs at {name}/{actor}/{idx}')
                    for c,z in zip(('A','B'),pair,strict=True):
                        work=[r for r in calls if r[1]==c]
                        definite=any(r[5]<=t<r[6] for r in work)
                        possible=any(r[4]<=t<r[7] for r in work)
                        metric=('TP' if z else 'FN') if definite else 'unknown' if possible else ('FP' if z else 'TN')
                        marked[mode,c] += z
                        for k in ('all',region):
                            matrices[f'{mode}/{c}/{k}'][metric]+=1
                        if region!='silence':
                            matrices[f'{mode}/{c}/available'][metric]+=1
                            if mode=='q4' and metric=='FN':
                                intervals=service_intervals[actor,c]
                                matching={(start,end) for r in work if r[5]<=t<r[6]
                                          for start,end in intervals if r[5]<=start<end<=r[6]}
                                label='ambiguous_correspondence'
                                if len(matching)==1:
                                    start,end=matching.pop()
                                    label=('before_observed_admission' if t<start else
                                           'after_observed_completion' if t>=end else 'during_service')
                                remaining[c][label]+=1
                        if mode=='q4' and region=='restored' and z==1 and points[0][('A','B').index(c)]==0:
                            recovery[c][metric]+=1
                            last=next(row for row in reversed(packets) if row[4]<t)
                            if any(cc==c and pf is not None and pf[4]==3 and 1_530_000_000<pf[5]<=1_755_000_000
                                   for cc,token,depth,pf in last[6]):
                                recovery[c][metric+'_with_matching_birth_during_silence']+=1
            for c in ('A','B'):
                if not any(r[1]==c for r in calls):
                    neg[c]+=1
                    for mode in ('q3','q4'):
                        alarm[mode,c]+=int(marked[mode,c]>0)
        check(len(events)==600,'unregistered or missing event')
    check(dict(matrices)==summary['tick_confusion'],'wrong confusion matrices by interval')
    for mode in ('q3','q4'):
        lat=summary['local_receiver_delivery_ns'][mode]
        check((count[mode],late[mode],worst[mode])==(lat['n'],lat['late_over_15ms'],lat['max_ns']),'latency mismatch')
        for c in ('A','B'):
            s=summary['sessions_by_code'][f'{mode}/{c}']
            check((neg[c],alarm[mode,c])==(s['negative'],s['whole_negative_ever_positive']),'negative sessions mismatch')
    passed=all(neg[c]>0 and summary['sessions_by_code'][f'q4/{c}']['positive']>0 and alarm['q4',c]==0 and
               matrices[f'q4/{c}/restored']['FN']<matrices[f'q3/{c}/restored']['FN'] and
               10*matrices[f'q4/{c}/available']['TP']>=9*sum(matrices[f'q4/{c}/available'][m] for m in ('TP','FN'))
               and matrices[f'q4/{c}/available']['TP']>0 for c in ('A','B'))
    return {'registered_profile_primary_criterion_met':passed,'live_decision_records_independently_reproduced':dict(count),
            'frozen_Q3_points_recovered_by_ignoring_all_admission_records':count['q3'],
            'delivery_delays_over_15ms':dict(late), 'service_source_verification':dict(historical),
            'restored_ticks_with_new_positive_point':{c:dict(v) for c,v in recovery.items()},
            'post_hoc_available_FN_vs_same_code_service_interval_inside_caller_bracket':
                {c:dict(v) for c,v in remaining.items()}}


if __name__=='__main__':
    print(json.dumps(verify(HERE/'measured'),sort_keys=True))
