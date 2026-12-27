"""Paired audit for the bound receiver, including isolated field substitutions."""
from collections import Counter, defaultdict
import sys
import score216 as prior
import live216b as run
from live216b import p,t,HERE,check,digest,Work,Witness,BoundContinuation
from phase_request_effect import Outcome

PIN = '2b2eef94d19476e80fbfe5d301f65d2dfee259b91207b522de56285004e1f827'


def replay(row, defect=None):
    a,b,k,v,returned,_,pre,opened,mask,current,final,*_ = row
    raw,cut,_,issued = pre
    item = Witness(prior.binding(raw[0]),*raw[1:]) if raw else None
    data = prior.binding(current)
    if defect:
        item = item._replace(effect=item.effect._replace(once=True))
        if defect=='both':
            data = data._replace(once=True)
    expected = Work(*a[:3],'metric',int(len(v)==1),len(v))
    obj = BoundContinuation(Work(*a),expected,k,returned,v[-1],verified=True)
    issue = obj.preview(item,cut,trusted=True)
    out = obj.consume(item,issued,opened,final[0],Work(*b),data,mask,locked=True,trusted=True)
    return list(issue),list(out)


def substitutions(rows):
    by_field = defaultdict(Counter)
    for control,row in rows:
        a,b,k,v,returned,_,pre,opened,mask,current,final,*_ = row
        raw,cut,_,issued = pre
        w = Work(*b)
        check(replay(row)[0]==pre[2])
        for name,value in [('request','elsewhere'),('service',w.service+1),
                           ('resource',w.resource+1),('task','other'),
                           ('version',w.version+1),('session','other')]:
            edited = list(row)
            edited[1] = list(w._replace(**{name:value}))
            _,old = prior.replay(edited)
            _,new = replay(edited)
            d = by_field[name]
            d['n'] += 1
            d['old_kept'] += old[2]
            d['old_unique'] += old[0]!=3
            d['new_kept'] += new[2]
            d['new_unique'] += new[0]!=3
            check(new==list(Outcome()))
    return dict(by_field)


def validate(refs,pairs,horizon):
    return prior.audit(refs,pairs,horizon,verify=replay,raw_pin=PIN)


def report():
    prior.report()
    check(digest(HERE/'live216b.json')==PIN)
    a = p.c.read('live216')
    b = p.c.read('live216b')
    check(b['pins']==run.pins() and b['reference']==a['reference'])
    refs = t.unpack(b['reference'])
    jobs = t.unpack(b['observed'])
    prev = t.unpack(a['observed'])
    s = validate(refs,jobs,p.c.read('horizon216'))
    changes = Counter()
    pairs = defaultdict(Counter)
    for ref,before,after in zip(refs,prev,jobs,strict=True):
        length,once,side,flip,case,r = ref
        for arm in (0,1):
            check(all(before[arm][i]==after[arm][i] for i in
                      (0,1,2,3,8,9,12,13,15)))
        check(replay(before[1])[0]==before[1][6][2])
        changes['affected_on_first_capture'] += replay(before[1])[1]!=before[1][10][1]
        changes['shifted_preview'] += before[1][6][2]!=after[1][6][2]
        changes['shifted_final'] += before[1][10][1]!=after[1][10][1]
        if once and case=='ok':
            for key,rows in [('original',before),('bound',after)]:
                c,z = rows
                group = key+('_long' if length else '_short')
                d = pairs[group]
                span = c[7]-c[4]
                d['n'] += 1
                d['seen_by_control'] += z[6][0][2]-z[4]<span
                d['preview_before_control'] += z[6][3]-z[4]<span
                d['preview_before_control_first' if r%2==0 else
                  'preview_before_measured_first'] += z[6][3]-z[4]<span
    s['replay_old'] = substitutions(prev)
    s['replay_bound'] = substitutions(jobs)
    s['differences'] = changes
    s['comparisons'] = pairs
    return s


if __name__=='__main__':
    t.save('score216b',report(),sys.argv[1:])
