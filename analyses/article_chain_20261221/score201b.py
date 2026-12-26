"""Derive actual destinations from deposits alone, then join timing and assignment."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import live201b as trial
from live201b import HERE, check, digest, save, Work, m
from phase_request_history import LIMIT
from phase_request_receiver import compatible
from score200c import SEAL as ARCHIVE, archives, reference, unpack, firsts

SEAL = '90d8c31bfed3c7e1c2f695d05cdfbc3904d3186daa18305316abdcfa800e093c'


def deposited(prior,now,total):
    check(len(prior)==len(now)==2 and total>0)
    delta = [y-x for x,y in zip(prior,now,strict=True)]
    check(delta in ([0,total],[total,0]))
    return ('left','right')[delta.index(total)]


def audit_row(expected,t,candidate,ctrl,at_use):
    stamp,n,entered,issued,retired,drained,closed,prev,mask,proof = candidate
    t0,start,received,checked,sql,use,end = stamp
    base,count = ctrl
    check(count==n and len(base)==len(stamp)==7 and stamp==sorted(stamp) and base==sorted(base))
    check(t0<=entered<=issued<=drained<=closed and end<=retired<=drained)
    relation,response,kind = proof
    actual = 'match' if expected==t else 'conflict'
    check(relation in ('match','conflict','unknown') and 1<=response<=63)
    check(kind in ('missing','outside','sampled'))
    if kind=='sampled':
        check(t0<issued<start and received-t0<LIMIT)
        check(response==compatible(mask,relation))
    else:
        check(response==63)
    registered = relation==actual and checked<use
    paired = registered and checked-t0<min(LIMIT,base[5]-base[0])
    after = registered and checked-start<min(LIMIT,base[5]-base[1])
    return dict(n=1,match=int(actual=='match'),conflict=int(actual=='conflict'),
                binding=int(actual==relation),order_only=int(actual=='match'),
                before_use=int(registered),before_sql=int(relation==actual and checked<sql),
                strict=int(paired),from_call=int(after),
                prepared=int(kind=='sampled'),late=int(kind=='outside'),
                no_frame=int(kind=='missing'),phase_strict=int(kind=='sampled' and paired),
                got_correct=int(response==1),got_excluded=int(not response&1),
                true_at_deadline=int(response==1 and paired),
                raw_correct=int(mask==1),raw_excluded=int(not mask&1),
                compatible_excluded=int(not compatible(mask,relation)&1),
                stale=int(issued<start and start-t0>=LIMIT),
                changed_time=int([prev,mask]!=list(at_use)),prior_false=int(not prev&1),
                after_end_rejected=1)


def replay_owner(scope,models):
    table,prefixes,weights = models
    return m.live.TaskObserver(scope,table,prefixes,*weights,m.p.LIMITS)


def reissue(owner,w,t,hidden):
    field = (m.p.Hint(w.request,w.session,'GET',w.service) if hidden else
             m.Intake(m.Query(w.request,w.session,w.resource,'GET'),w.service))
    choice, = owner.begin(t,(field,),complete=True)
    replies = {}
    if choice.question:
        q = choice.question
        replies[w.request] = m.p.Answer(q,w.resource in q.members,t+1)
    result, = owner.issue(t+2,replies,trusted=True)
    check(owner.close((m.Link(w.request,w.session),),t+3,{w.request:200},verified=True))
    return result


def compare_archive(root):
    check(digest(HERE/'stream200.json')==ARCHIVE)
    doc = m.c.read('stream200')
    rows = defaultdict(Counter)
    for i,rec in enumerate(archives.m.source(root)):
        refs = reference(rec)
        first = firsts(rec,refs)
        for mode in ('single','bursts'):
            v = doc['records'][f'{mode}/{i}/true']['columns'][1]
            for j,(mask,ref) in enumerate(zip(unpack({'masks':v},len(refs)),refs,strict=True)):
                target = 1<<ref[3]
                guarded = compatible(mask,'match')
                for k in ('all',f'q{ref[3]}',*(['first_q1'] if j in first and target==2 else [])):
                    rows[mode+'/'+k].update(n=1,correct=int(mask==target),
                        after=int(guarded==target),excluded=int(not mask&target),
                        after_excluded=int(not guarded&target))
    return rows


def score(root):
    check(digest(HERE/'live201b.json')==SEAL)
    doc = m.c.read('live201b')
    check(doc['pins']==trial.pins() and len(doc['groups'])==64)
    stats = defaultdict(Counter)
    pairs = Counter()
    models = m.engine()
    for i,(route,hidden,n,rep,order) in enumerate(trial.design()):
        finals = []
        for member in range(2):
            run_id = 2*i+member
            arms = doc['groups'][run_id]
            check([x[0] for x in arms]==[rep%2,1-rep%2])
            control,measured = dict(arms)[0],dict(arms)[1]
            check(len(measured)==len(control)==4)
            ref = [0,0]
            booked = invoked = None
            for j,((key,expected,raw,l,r),(key0,allowed,ctrl,l0,r0)) in enumerate(
                    zip(measured,control,strict=True)):
                check((key,expected,l,r)==(key0,allowed,l0,r0))
                w = Work(*key)
                check(w==Work('s'+str(run_id),'batch'+str(run_id),1,str(run_id*4+j),
                              m.ROUTES[route][j],j))
                check(raw[1]==n and expected==('left','right')[(i+j)%2])
                check(ctrl[0][-1]<=raw[0][0] if rep%2==0 else raw[6]<=ctrl[0][0])
                total = n*(1+100*w.resource+10000*w.service)+n*(n-1)//2
                t = deposited(ref,(l,r),total)
                ref = [l,r]
                if not j:
                    booked,invoked = (replay_owner(w[:3],models) for _ in range(2))
                check(list(reissue(booked,w,raw[0][0],hidden))==raw[7:9])
                at_use = reissue(invoked,w,raw[0][1],hidden)
                row = audit_row(expected,t,raw,ctrl,at_use)
                check(row['conflict']==int(j==3 and order==member))
                for label in ('all',f'position/{j}',f'size/{n}',f'pause/{int(j==2)}',
                              f'conflict/{row["conflict"]}'):
                    stats[label].update(row)
                if j==3:
                    finals.append((row,raw[8],raw[9][0]))
        x,y = finals
        pairs.update(n=1,same_estimate=int(x[1]==y[1]),
                     same_record=int(x[2]==y[2]),
                     **{k:int(bool(x[0][k] and y[0][k])) for k in
                        ('before_use','binding','order_only','strict','from_call','before_sql')})
    check(stats['all']['n']==256 and stats['all']['conflict']==32)
    return dict(counts=stats,pairs=pairs,unconditional=compare_archive(root),
                local_only=stats['all']['before_use']==256,seal=SEAL,
                autonomous_incidents=None)


if __name__ == '__main__':
    save('score201b',score(Path(sys.argv[1])),sys.argv[2:])
