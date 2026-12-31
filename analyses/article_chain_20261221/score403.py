"""Verify the archive identity, then open truth for previously fixed measurements."""
from collections import Counter, defaultdict
from statistics import median
from capture403 import records, require


def evaluate(rows):
    groups = defaultdict(Counter)
    pairs = defaultdict(Counter)
    times = defaultdict(list)
    for (name,key,work),(src,sid,lines) in zip(rows,records(True),strict=True):
        require((name,key)==(src,sid))
        for index,mode,order,obs,results in work:
            truth = [line[index] for line in lines]
            tags = ['all',name,mode]
            if truth[0]!=truth[1]:
                tags += ['diff','diff_'+name,'diff_'+mode,'diff_q'+str(truth[1])]
            both = []
            for side,(reverse,ctrl,trial,old,variants) in enumerate(results):
                enter0,read0 = ctrl
                sent,posted,enter,received,read,decision = trial
                q = truth[side]
                bit = 1 << q
                prev,full,code_lost,protected_lost = obs[side]
                require(full==decision and (not side and not q or side==1))
                def ok(t):
                    return 0<t<min(read,read0,250_000_000)
                end = ok(received) and 0<received-enter<min(read0-enter0,250_000_000)
                point = dict(n=1, correct=int(full==bit),excluded=int(not full&bit),
                    prev=int(prev==bit),prev_ex=int(not prev&bit),
                    loss_prev=int(code_lost==bit),loss_prev_ex=int(not code_lost&bit),
                    loss=int(protected_lost==bit),loss_ex=int(not protected_lost&bit),
                    old_phase=int(old[0]==bit),old_joint=int(old[1] and old[0]==bit),
                    old_owner=int(old[1]),old_ex=int(not old[0]&bit),
                    union=int((obs[0][1]|obs[1][1])==bit),
                    dispatch=int(ok(sent) and full==bit),queued=int(ok(posted) and full==bit),
                    receiver=int(ok(received) and full==bit),strict=int(end and full==bit),
                    possible=int(ok(enter)),before=int(received<read),
                    receipt_tied=int(received==read),control_tied=int(received==read0),
                    possible_strict=int(ok(enter) and enter0<read0),
                    receiver_local=int(0<received-enter<min(read-enter,read0-enter0,250_000_000)
                                       and full==bit))
                for label,(mask,link) in zip(('context','route','missing','conflict','swapped','stale'),
                                             variants,strict=True):
                    point.update({label+'_joint':int(link==1 and mask==bit),
                                  label+'_phase':int(mask==bit),label+'_wrong':int(link==2),
                                  label+'_ex':int(not mask&bit)})
                for tag in tags+['q'+str(q),'control_first' if not reverse else 'observe_first',
                                 'first' if order==side else 'second']:
                    groups[tag].update(point)
                both.append(point)
                for k,v in (('publish',sent),('queue',posted),('start',enter),('receive',received),
                            ('duration',received-enter),('original',read0),('observed',read),
                            ('local_original',read0-enter0),('local_observed',read-enter)):
                    times[k].append(v)
            for tag in tags:
                pairs[tag].update({k:int(both[0][k] and both[1][k]) for k in both[0]})
    require(sum(pairs['diff_'+name]['n'] for name in ('r04','r05'))==1544)
    require(groups['all']['n']==2*pairs['all']['n'])
    return dict(calls=groups,pairs=pairs,median_ns={k:median(v) for k,v in times.items()})
