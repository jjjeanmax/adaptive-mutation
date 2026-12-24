"""Reproduce the two local jitter streams with independent batch construction."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import buffer89
from buffer89 import (input_rows,load,PIN,WAITS,read,sha,check,RiskStream,transform,
                      SOURCES,ns,infer,METHODS,HERE,DENSE,PROFILES,runs,
                      timeline,threadpool_limits,changes,summarize,match,write,macro_f1)
from phase_replay.risk_fit import slices


def anchor_rows(rows):
    for row in rows:
        yield {**row,**{k:row[k][::4] for k in ('cuts','labels','arrivals','stops','calls','service','waits')}}


def groups(archive,mode,path):
    log = read(path)
    check((log['mode'],log['wait'],log['script'],log['selection'],log['methods'])==
          (mode,WAITS[mode],sha(Path(buffer89.__file__)),PIN,list(METHODS)),'trace')
    head,models = load(PIN)
    state = RiskStream(head)
    out = {m:{p:[] for p in PROFILES} for m in METHODS}
    for (r,scope,raw),(rid,obs) in zip(input_rows(archive),log['runs'],strict=True):
        check(r['run_id']==rid,'trace identity')
        if mode=='buffer':
            check(all(0<=ns(e['received_s'])-ns(e['occurred_s'])<=WAITS[mode] for e in raw),'bound')
            events = sorted((dict(e,received_s=e['occurred_s']) for e in raw),key=lambda e:e['received_s'])
        else:
            events = raw
        for (t,batch),(lag,*calls) in zip(slices(events,DENSE),obs,strict=True):
            actual,_,_ = infer(state,models,tuple(scope),t,batch,SOURCES)
            check(actual==calls,'offline projection')
        state.close(tuple(scope))
        row = timeline(r,DENSE,[(v[0],v[1]) for v in obs])
        row['arrivals'] = [t+WAITS[mode] for t in row['arrivals']]
        for i,m in enumerate(METHODS):
            out[m][r['profile']].append(dict(row,calls=[v[1+i] for v in obs]))
    return out


def evaluate(rows):
    summary = summarize(list(anchor_rows(rows)))
    summary.pop('changes')
    for key in ('cut','at_use'):
        summary[key]['macro_f1'] = macro_f1(summary[key]['confusion'])
    edges = [e for row in rows for e in changes(row)]
    summary['changes'] = {name:dict(n=len(part),latest=sum(e['latest'] for e in part),
        wrong=sum(e['wrong_at_deadline'] for e in part),
        unknown=sum(e['ambiguous_at_deadline'] for e in part),
        unavailable=sum(e['no_opportunity'] for e in part)) for name,part in
        [('all',edges),('back',[e for e in edges if e['q']==0])]}
    return summary


def score(archive,mode,path):
    output = dict(trace=sha(path),selection=PIN,mode=mode,wait=WAITS[mode],all={},profiles={})
    prior = read(HERE/'jitter89.json')
    for m,by in groups(archive,mode,path).items():
        profile = {p:evaluate(part) for p,part in by.items()}
        s = evaluate([r for part in by.values() for r in part])
        s['cut_passes'] = sum(len(z['cut']['pass_both']) for z in profile.values())
        s['use_passes'] = sum(v['met'] for z in profile.values() for v in z['at_use']['classes'])
        if mode=='arrival':
            check(prior['all'][m]['confusion']==s['cut']['confusion'],'jitter')
        output['profiles'][m] = profile
        output['all'][m] = s
    return output


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in WAITS and flags in ([],['--write']),'mode')
    target = HERE/(mode+'89_check.json')
    with threadpool_limits(limits=1):
        output = score(runs(Path(root),'r06'),mode,HERE/(mode+'89_timing.json'))
    if flags:
        write(target,output)
    else:
        match(output,read(target))
    for k,r in output['all'].items():
        print(mode,k,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),r['at_use']['wrong'])
