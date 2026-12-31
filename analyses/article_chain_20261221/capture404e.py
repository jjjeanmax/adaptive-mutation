"""Audit what can be recovered without a parent lookup. Public aggregates only."""
from collections import Counter
from decimal import Decimal
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture404b import (HERE, US, ACCESS, read, begin, sensor, check,
                         logins, predictions, record, truth, git)
from capture404d import (FDR, Q5, BOTH, action, processes, cloud, compare, evidence,
                         tally)
from phase_session_scope404 import Notice, direct, candidate, conditional_action

OUT='results404e.json'


def kind(p):
    # Only the operation position for this limited syntax. Never parse objects or endpoints.
    words = (p.get('CommandLine') or '').lower().split()
    if len(words)<3 or words[0].rsplit('/',1)[-1]!='aws' or words[1].startswith('-'):
        return BOTH
    return action(words[2])


def focus(p):
    return p['ImageFileName'].rsplit('/',1)[-1]=='aws'


def end(p):
    return int(Decimal(p['ProcessEndTime'])*US)


def local(p):
    return direct(p.get('ParentProcessId'),p.get('SessionProcessId'),
                  p.get('ParentBaseFileName')=='bash')


def run():
    # Build candidates over the full stream, not just designated direct children.
    entries = logins()
    scope = object()
    handles = [object() for _ in entries]
    ids = {x:i for i,x in enumerate(handles)}
    host,user,_ = entries[0][1]
    ps = [p for p in (json.loads(l) for l in read(FDR)) if 'ProcessStartTime' in p]
    chosen = [p for p in ps if local(p)]
    allowed = [p for p in chosen if p.get('ComputerName')==host and p.get('UserName')==user]
    clients = sorted([p for p in allowed if focus(p)],key=begin)
    check(all(begin(p)<=sensor(p) for p in ps),'inverted timestamps')
    variants = predictions(entries)
    check(len(set(p['TargetProcessId'] for p in ps))==len(ps),'nonunique process')
    modes = {}

    def arm(name,forecast='base',lag=0,ends=True,drop=None):
        notices = [Notice(scope,handles[i],t,t+lag,variants[forecast][i].retained,
                          e if ends else None,e+lag if ends else None)
                   for i,(t,_,_,_,e) in enumerate(entries) if drop!=i]
        decisions={}
        for p in allowed:
            answer = candidate(scope,begin(p),sensor(p),notices)
            mask = conditional_action(p.get('ParentProcessId'),p.get('SessionProcessId'),
                                      p.get('ParentBaseFileName')=='bash',answer,kind(p) if focus(p) else BOTH)
            decisions[p['TargetProcessId']] = (ids[answer.session] if answer else None,mask)
        modes[name]=decisions

    arm('full')
    arm('no_close',ends=False)
    for lag in (250,1000,3000,60000):
        arm('delay'+str(lag),lag=lag*1000)
    # Forecast and candidate stream both lose the same login. Never join a closing
    # message without the opening. The retained origin rule uses only earlier logins.
    for i in range(len(entries)):
        arm('drop'+str(i),'drop'+str(i),drop=i)
        arm('reuse'+str(i),'reuse'+str(i))

    # From here on use later information for audit only.
    expected = {p['TargetProcessId'] for p in ps if p.get('ParentBaseFileName')=='sshd-session'
                and p['ImageFileName'].rsplit('/',1)[-1]=='bash'}
    actual = {p['TargetProcessId'] for p in chosen}
    reference = {p['TargetProcessId'] for p in ps if p['ParentProcessId'] in expected}
    count = dict(all=len(ps),chosen=len(actual),reference=len(reference),
                 extra=len(actual-reference),missed=len(reference-actual),
                 allowed=len(allowed),clients=len(clients),all_clients=sum(map(focus,ps)))
    check(actual==reference,'scope differs, audit false links first')
    def overlapping(p):
        return [i for i,(s,_,_,_,e) in enumerate(entries) if s<=begin(p)<=e]

    def matching(p):
        return [q for q in ps if q['ParentProcessId']==p['TargetProcessId'] and focus(q)
                and p['SessionProcessId']==q.get('SessionProcessId')
                and p.get('UserName')==q.get('UserName') and p['aid']==q['aid']
                and begin(p)<=begin(q) and kind(p)==kind(q)!=BOTH]
    pairs = [matching(p) for p in clients]
    paired = Counter()
    for p,qs in zip(clients,pairs,strict=True):
        paired['strict_type_agrees'] += int(kind(p)==action(p.get('CommandLine')))
        paired['start_early'] += int(sensor(p)-begin(p)<250000)
        paired['launcher_finished'] += int(end(p)<=sensor(p))
        paired['single_child'] += int(len(qs)==1)
        if len(qs)==1:
            q,=qs
            paired['observed_during_child'] += int(begin(q)<=sensor(p)<end(q))
            paired['child_finished_at_own_stamp'] += int(end(q)<=sensor(q))
    margins = [(end(qs[0])-sensor(p))//1000 for p,qs in zip(clients,pairs,strict=True) if len(qs)==1]
    check(len(margins)==len(clients),'incomplete pairing')
    masks = {mode:[v[p['TargetProcessId']][1] for p in clients] for mode,v in modes.items()}
    attributions={}
    for mode,decisions in modes.items():
        stats = Counter()
        for p in allowed:
            guess,_=decisions[p['TargetProcessId']]
            opts=overlapping(p)
            if guess is None:
                stats['unknown']+=1
            elif guess not in opts:
                stats['incompatible']+=1
            elif len(opts)>1:
                stats['ambiguous_selected']+=1
            else:
                stats['unique_compatible']+=1
        attributions[mode]=stats

    direct_rows,fields=processes()
    z,scope_counts,ev=cloud()
    old=json.loads(git('show','HEAD:./results404d.json'))
    check(z==old['totals'] and fields==old['fields'] and scope_counts==old['scope']
          and compare(ev,direct_rows)==old['timing'],'service rescore')
    check([(begin(p),sensor(p),kind(p)) for p in clients]==[(x,y,m) for x,y,_,m in direct_rows],
          'different client projection')
    target = [t for t,ok in ev['S6'] if ok]
    floor=min(target)
    details={}
    def project(ms):
        return [(begin(p),sensor(p),None,m) for p,m in zip(clients,ms,strict=True)]
    for mode,ms in masks.items():
        rows=project(ms)
        details[mode]=dict(s5=tally(evidence(rows,t,1,0,False) for t,_ in ev['S5']),
                           s6_first=evidence(rows,ev['S6'][0][0],1,0,False),
                           reads=tally(evidence(rows,t,1,0,False) for t in target),
                           first=evidence(rows,floor,1,0,False))
    rows=project(masks['full'])
    skips=[evidence(rows[:i]+rows[i+1:],floor,1,0,False) for i in range(len(rows))]
    signal,=[p for p in rows if p[-1]==Q5]
    timing = dict(first_n=target.count(floor), drop_first=tally(skips),
                  lead_us=floor-signal[1], since_start_us=signal[1]-signal[0],
                  lag250_possible=evidence(rows,floor,1,250000,True),
                  lag250_strict=evidence(rows,floor,1,250000,False))
    # No attribution grades are assigned from this step. Only a scenario comparison.
    y=truth(entries)
    check(all(len(overlapping(p))==1 and y[overlapping(p)[0]]==ACCESS for p in clients),
          'scenario overlap differs')
    return dict(counts=count,pairs=paired,remaining_ms=margins,scope=attributions,
                conditional=details,timing=timing)


if __name__=='__main__':
    check(sys.argv[1:] in (['--verify'],['--collect']),'specify mode')
    result=run()
    if sys.argv[1:]==['--collect']:
        record(OUT,result)
    else:
        check(json.loads((HERE/OUT).read_bytes())==result,'aggregate mismatch')
    print(result['counts'],result['pairs'],result['timing'])
