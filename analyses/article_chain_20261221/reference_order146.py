"""Label-side audit of the pinned r08b archive only, never an estimator input.

A ledger timestamp is not a sequence number. Additional order follows only
under the one-worker and complete-call contract of the pinned collector.
Retain primary reference, and fail on an unsupported reason or ordering.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from scored144 import PIN, verify, trial, p, read, save, digest, check, HERE, ref
from score138 import clock

DIAG = 'loopback_entity_diagnostic_r08b.py'
SOURCE = {p.SNAPSHOT:p.HISTORICAL,
          DIAG:'0ab1c43771f2a27c0f8a2f591947f14b1f1113aacc2e4713b2b81f4e2ca185be'}
VIEWS = ('primary','strict','ordered')
# (prior, current, recorded reason): (method, is registry, result, next method)
# Constrained to the branches actually observed, never generalized to new data.
RULES = {
    (0,1,'begin_observation'):('GET',True,200,'GET'),
    (1,2,'service_observed'):('GET',True,200,'POST'),
    (2,3,'session_issued'):('POST',False,200,'GET'),
    (3,4,'authorized_items_received'):('GET',False,200,'POST'),
    (4,5,'peer_session_issued'):('POST',False,200,'GET'),
    (3,1,'configuration_response'):('GET',False,409,'GET'),
    (4,1,'configuration_response'):('POST',False,409,'GET'),
    (3,0,'agent_stopped'):('GET',False,200,None),
    (5,0,'agent_stopped'):('GET',False,200,None),
}


def provenance(root):
    p.provenance(root)
    pub = p.m.pinned(p.m.PUBLIC,p.m.PUBLIC_SHA)
    check(pub['source_changed_during_collection'] is False)
    proof = p.m.pinned(root/'prepared.json',pub['prepared_sha256'])
    for name,pin in SOURCE.items():
        check(p.sha256((root/'source_snapshot'/name).read_bytes()).hexdigest()==pin
              and proof['source_sha256'][name]==pin and digest(p.LAB/name)==pin)


def cut(transition,rows,stamp,censored):
    """Last return preceding phase() in one serialized episode.

    Rows are (registration, return, method, registry, status).
    The first request of an episode precedes begin_observation; the next
    request can already follow it at the same clock reading. Other observed
    boundaries end a call group. Check the adjacent calls independently.
    """
    check(transition in RULES and rows)
    method,registry,status,next_method = RULES[transition]
    reason = transition[2]
    tied = [k for k,x in enumerate(rows) if x[1]==stamp]
    check(1<=len(tied)<=2)
    if reason=='begin_observation':
        k = 0
        check(tied[0]==0)
    elif reason=='service_observed':
        k = tied[-1]
        check(k>0 and rows[k-1][2:4]==('GET',False))
    else:
        check(len(tied)==1)
        k = tied[0]
    check(rows[k][2:]==(method,registry,status))
    if reason=='peer_session_issued':
        check(k>0 and rows[k-1][2:]==('POST',False,200))
    if reason=='configuration_response':
        check(k>0 and rows[k-1][4]==200)
    if next_method is None:
        check(k==len(rows)-1 and not censored)
    elif k+1<len(rows):
        check(rows[k+1][0]>=stamp and rows[k+1][2:4]==(next_method,False))
    else:
        check(censored and reason=='authorized_items_received')
    return k


def ordered_calls(run):
    check(run['clock']=='common_monotonic_in_one_process'
          and run['timing_plan']['repeat_episodes'] is True
          and run['source_status']==dict(auth='available',flow='available',http='available'))
    log = run['clients']
    client = {c['actual_response_binding']['request_id']:c for c in log}
    calls = [e for e in run['events'] if e['source']=='http' and e['target']!='peer']
    check(len(calls)==len(log)==len(client))
    check(all(clock(a['time_s'])<=clock(b['time_s']) for a,b in zip(log,log[1:])))
    check(all(clock(a['received_s'])<=clock(b['received_s']) for a,b in zip(calls,calls[1:])))
    lines = defaultdict(list)
    for k,e in enumerate(calls):
        c = client.pop(e['request_id'])
        check(e['status']==c['status'] and c['actor'] in ('legit','agent'))
        at,returned = clock(e['received_s']),clock(c['time_s'])
        check(clock(e['occurred_s'])<=at<=returned and e['status']>0)
        lines[c['actor']].append((k,(at,returned,e['method'],e['target']=='registry',e['status']),c))
    check(not client)
    for actor,items in lines.items():
        check([c for _,_,c in items]==[c for c in log if c['actor']==actor])
        check(all(a[1]<=b[0] for (_,a,_),(_,b,_) in zip(items,items[1:])))
    return [(k,row) for k,row,_ in lines['agent']]


def ordering(run, *, stats=None):
    """Return one of before, after or apart per score138.reference entry.

    Caller must use provenance(root) and p.m.source(root) with the sealed
    archive. Only the changing participant's coincident rows are ordered.
    Unsupported branches invalidate the audit instead of guessing.
    """
    counts = Counter() if stats is None else stats
    refs = ref.reference(run)
    end = clock(run['observation_end_s'])
    tags = ['apart']*len(refs)
    calls = ordered_calls(run)
    episodes = [(clock(e['started_s']),clock(e['ended_s']),e['right_censored'])
                for e in run['episodes']]
    check(all(a<b for a,b,_ in episodes) and all(x[1]<y[0] for x,y in zip(episodes,episodes[1:])))
    check(all(sum(a<=row[0]<=row[1]<=b for a,b,_ in episodes)==1 for _,row in calls))
    truth = [(clock(x['time_s']),x['state'],x['reason']) for x in run['truth']]
    check(truth[0]==(0,0,'start') and all(x[0]<y[0] for x,y in zip(truth,truth[1:])))
    check(all(sum(a<=stamp<=b for a,b,_ in episodes)==1 for stamp,_,_ in truth[1:]))
    for a,b,censored in episodes:
        local = [(k,row) for k,row in calls if a<=row[0]<=row[1]<=b]
        rows = [row for _,row in local]
        steps = [(stamp,q,r) for stamp,q,r in truth[1:] if a<=stamp<=b]
        check(steps and steps[0][2]=='begin_observation' and steps[-1][1]==0)
        previous,index = 0,-1
        for stamp,q,reason in steps:
            if stamp>=end:
                check(reason=='observation_horizon' and censored and stamp==steps[-1][0])
                counts['outside'] += 1
                continue
            k = cut((previous,q,reason),rows,stamp,censored)
            check(k>index)
            index = k
            counts['changes'] += 1
            counts['double_return'] += int(sum(row[1]==stamp for row in rows)==2)
            for pos,(j,row) in enumerate(local):
                if row[0]!=stamp:
                    continue
                check(row[1]==stamp and tags[j]=='apart' and refs[j][3:6]==(q,previous,True))
                tags[j] = 'before' if pos<=k else 'after'
                counts[tags[j]] += 1
            previous = q
    for tag,x in zip(tags,refs,strict=True):
        check((tag!='apart')==(x[2]=='agent' and x[5]))
        counts['routine_at_change'] += int(x[2]=='legit' and x[5])
    return tuple(tags)


def audit(root):
    provenance(root)
    check(digest(HERE/'times144.json')==PIN and digest(HERE/'times143c.json')==trial.TRACE)
    data = read(trial.NAME)
    prior = read('times143c')['batches']
    check(data['pins']==trial.pins() and data['earlier']==trial.TRACE)
    baseline = read('scored144')
    check(baseline['trace']==PIN)
    stats = Counter()
    groups,coincident = defaultdict(Counter),defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        tags = ordering(run,stats=stats)
        for mode in trial.MODES:
            key = f'256/{mode}/{i}'
            answers = p.unpack(data['batches'][key][1])
            past = p.unpack(prior[key+'/0'][1])
            for x,tag,row,old in zip(refs,tags,answers,past,strict=True):
                verify(row)
                mask = row[1]
                check(old[0]==row[0]==mask)
                q,prev = x[3:5]
                if tag!='apart':
                    for group in ('all',tag,f'q{prev}_q{q}'):
                        c = coincident[f'{mode}/{group}']
                        c['n'] += 1
                        c['excluded'] += int(not mask & (1<<q))
                        c['prior_right'] += int(mask==1<<prev)
                        c['prior_in'] += int(bool(mask & (1<<prev)))
                        c['right'] += int(mask==1<<q)
                        c['neither'] += int(not mask & ((1<<q)|(1<<prev)))
                        c['room'] += int(x[0]<x[1])
                for name,phase in zip(VIEWS,(q,prev,prev if tag=='before' else q),strict=True):
                    for key2 in ('all',f'q{phase}'):
                        c = groups[f'{mode}/{name}/{key2}']
                        c['n'] += 1
                        c['right'] += int(mask==1<<phase)
                        c['excluded'] += int(not mask & (1<<phase))
                        c['ambiguous'] += int(mask.bit_count()>1)
    check(i==11 and stats['changes']==108 and stats['outside']==8)
    for key,c in groups.items():
        mode,view,phase = key.split('/')
        if view=='primary':
            original = baseline['groups'][f'256/{mode}/checked/{phase}']
            check(all(v==original[k] for k,v in c.items()))
        c['logical'] = c['n']>0 and c['right']*5>=c['n']*4 and c['excluded']*20<=c['n']
    return dict(pins=SOURCE, trace=PIN, counts=stats, groups=groups, coincident=coincident)


if __name__=='__main__':
    save('reference_order146',audit(Path(sys.argv[1])),sys.argv[2:])
