"""Пересчёт 246Б по записям источника, исполнителя и наблюдателя."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from statistics import median
import sys
import zlib

import live246b as x
from live246b import check, UNKNOWN

OUT = x.HERE / 'score246b.json'


def ordered(t, names, prior=0):
    for name in names.split():
        check(type(t[name]) is int and t[name] >= prior)
        prior = t[name]
    return prior


def table(values):
    seq = sorted(values)
    n = len(seq)
    return dict(n=n,median=median(seq),p95=seq[(95*n-1)//100],maximum=seq[-1])


def audit(block, roles, profile, observed):
    jobs = block['jobs']
    check(len(jobs)==x.WIDTH)
    ordered(block,'start prepared finished closed')
    bins = Counter()
    end, posted, emission, previous = block['prepared'],block['prepared'],0,block['start']
    for i, t in enumerate(jobs):
        check(i==t['index'] and t['kind']==roles[i])
        check(previous <= t['setup'] <= t['prepared'] <= block['prepared'])
        previous = t['prepared']
        if t['kind']=='first':
            check(t['warm'] is None)
        else:
            check(t['setup'] < t['warm'] < t['prepared'])
        ordered(t,'start work sampled cut available posted',posted)
        check(t['start']<t['work']<t['sampled']<t['cut'])
        check(profile=='batch' or t['start']>=end)
        ordered(t,'dequeue begin ready choice checked use done',max(t['available'],end))
        check(t['done']<=block['finished']<=t['released']<=block['closed'])
        check(t['correct'] is True and t['length']==len(x.REF))
        check(t['live']==(t['kind'] in ('first','active')))
        end,posted=t['done'],t['posted']
        received = t['received']
        if observed:
            posted = ordered(t,'copied',posted)
            emission = ordered(t,'observe emit',max(emission,t['available']))
            check(t['emit'] <= t['released'])
            a,b,k,until = t['proposed']
            check(1<=a<=63 and 1<=b<=63 and k==0 and until==t['start']+x.GAP)
            if t['kind']=='first':
                check((a,b)==UNKNOWN)
            if received is not None:
                ordered(t,'received effective checked',max(t['choice'],t['emit']))
        else:
            check('emit' not in t and 'proposed' not in t and received is None)
        expected = UNKNOWN
        if observed and received is not None and t['live'] and t['effective']<until:
            expected = (a,b)
        check(tuple(t['taken'])==expected)
        if observed and t['use']>=until:
            expected = UNKNOWN
        check(tuple(t['used'])==expected)
        bins[expected]+=t['length']
    check(sorted([*k,v] for k,v in bins.items())==block['bins'])


def point(job, ref, prev, old):
    a, _, _, until = job['proposed']
    start = job['start']
    emit, use = job['emit'],job['use']
    got = job['received'] is not None
    single = a.bit_count()==1
    applied = job['used'][0].bit_count()==1
    timely = job['checked'] < use < until and got and job['received'] < use
    # Для текущей работы в момент фактической готовности входа учитываем
    # любой незавершённый предыдущий номер, а не только ближайший.
    busy = any(p['begin']<=job['available']<p['ready'] for p in prev)
    pending = bool(prev and prev[-1]['done'] > job['available'])
    during = any(max(p['begin'],job['observe'])<min(p['ready'],emit) for p in prev)
    old_busy = any(p['begin']<=ref['available']<p['ready'] for p in old)
    checked = job['checked'] - start
    issue = emit - start
    baseline = ref['use'] - ref['start']
    dequeue = ref['dequeue'] - ref['start']
    metrics = dict(total=1, busy=busy,pending=pending,during=during,busy_control=old_busy,
                   waiting_control=bool(old and old[-1]['done']>ref['available']),
                   single=single,emit_before=emit<job['dequeue'],tie_dequeue=emit==job['dequeue'],
                   emit_before_use=emit<use,got=got,used=applied,strict=applied and timely,
                   rejected=got and not job['live'] and tuple(job['used'])==UNKNOWN,
                   checked_tie=got and job['checked']==use,
                   not_read_before_use=not got and emit<use,
                   expired=use>=until,alive=job['live'],
                   issue_control=issue<dequeue,issue_use_control=issue<baseline,
                   checked_use_control=got and checked<baseline,
                   strict_control=applied and timely and checked<baseline,
                   prepared_and_strict=applied and timely and emit<job['dequeue'],
                   prepared_and_control=applied and timely and emit<job['dequeue']
                       and issue<dequeue and checked<baseline,
                   prepared_in_both=emit<job['dequeue'] and issue<dequeue,
                   null_after_take=tuple(job['taken'])==UNKNOWN)
    def duration(t):
        return t['use']-t['start']
    times = dict(source=job['available']-start,post=job['posted']-job['available'],
                 next_queue=job['copied']-job['posted'],
                 wait=job['dequeue']-job['available'],wait_control=ref['dequeue']-ref['available'],
                 added_wait=job['dequeue']-start-dequeue,
                 observer_start=job['observe']-start,issue=issue,
                 compute=emit-job['observe'],to_use=duration(job),control=duration(ref),
                 added_to_use=duration(job)-duration(ref),compression=job['ready']-job['begin'],
                 control_compression=ref['ready']-ref['begin'],
                 to_finish=job['done']-start,
                 finished_control=ref['done']-ref['start'])
    return metrics,times


def score(data,rounds=x.ROUNDS):
    check(data['pins']==x.pins()==json.loads(x.LOCK.read_bytes()))
    counts, durations = defaultdict(Counter),defaultdict(lambda:defaultdict(list))
    pairs=0
    for entry, row in zip(x.schedule(rounds),data['rows'],strict=True):
        r,profile,rev,roles = entry
        check((row['r'],row['profile'],row['rev'])==(r,profile,rev))
        blocks=row['blocks']
        ctrl, obs = blocks['control'],blocks['observed']
        check(obs['closed']<=ctrl['start'] if rev else ctrl['closed']<=obs['start'])
        audit(ctrl,roles,profile,False)
        audit(obs,roles,profile,True)
        jobs,refs=obs['jobs'],ctrl['jobs']
        for k,b in [('observed',obs),('control',ctrl)]:
            times=durations[profile+'_block']
            times[k+'_setup'].append(b['prepared']-b['start'])
            times[k+'_elapsed'].append(b['jobs'][-1]['done']-b['jobs'][0]['start'])
            times[k+'_release'].append(b['closed']-b['jobs'][0]['start'])
        for i,(job,ref) in enumerate(zip(jobs,refs,strict=True)):
            m,t=point(job,ref,jobs[:i],refs[:i])
            pairs+=1
            g=profile+'_'+job['kind']
            groups=['all',profile,g,g+f'_order{rev}']
            if i==0:
                groups.append(profile+'_head')
            if job['kind']=='active':
                for tag in ('busy','pending','during','busy_control'):
                    if m[tag]:
                        groups.append(g+'_'+tag)
                groups.append(g+('_head' if i==0 else '_rest'))
            for key in groups:
                counts[key].update({k:int(v) for k,v in m.items()})
                if key in (profile,profile+'_active',profile+'_active_busy'):
                    for name,v in t.items():
                        durations[key][name].append(v)
    return dict(pairs=pairs,counts=counts,durations_ns={
        k:{name:table(v) for name,v in t.items()} for k,t in durations.items()})


def result():
    data=json.loads(zlib.decompress(b64decode(x.DEST.read_bytes().strip(),validate=True)))
    return dict(score(data),archive=x.digest(x.DEST),lock=x.digest(x.LOCK),
                native=data['native'],python=data['python'],zlib=data['zlib'])


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    data=result()
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(data==json.loads(OUT.read_bytes()))
    print('Проверено пар',data['pairs'],'SHA-256',x.digest(OUT))
