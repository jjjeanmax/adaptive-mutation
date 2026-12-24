"""Verify calls and attribute every anchor to one mutually exclusive outcome."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fresh90
from itertools import islice
from fresh90 import (PIN,DENSE,MODES,code,check,sha,HERE,read,pair,leader,load,GapStream,streams,
                     slices,data,SOURCES,threadpool_limits,PROFILES,timeline,LIMIT,write,match)
from verify_buffer89 import evaluate


def attribute(rows):
    by = [dict(n=0,late=0,empty=0,wrong_leader=0,below=0,timely=0) for _ in range(6)]
    for r in rows:
        for i in range(0,len(r['calls']),4):
            q,c,j = r['labels'][i],r['calls'][i],r['leaders'][i]
            t = r['arrivals'][i]
            dest = by[q]
            dest['n'] += 1
            if t>=r['stops'][i] or t>r['cuts'][i]+LIMIT:
                dest['late'] += 1
            elif j==6:
                dest['empty'] += 1
            elif j!=q:
                dest['wrong_leader'] += 1
            elif c==6:
                dest['below'] += 1
            else:
                check(c==q,'inconsistent call')
                dest['timely'] += 1
    return by


def metrics(rows):
    out = evaluate(rows)
    out['reasons'] = attribute(rows)
    for q,r in enumerate(out['reasons']):
        check(r['n']==out['cut']['denominators'][q] and r['timely']==out['cut']['timely'][q] and
              sum(r.values())==2*r['n'],'counts')
    return out


def reconstruct(archive,mode,path):
    words,models = load(PIN)
    states = GapStream(words)
    trace = read(path)
    check(trace['mode']==mode and trace['selection']==PIN and trace['script']==sha(Path(fresh90.__file__)),
          'configuration')
    old = read(HERE/(mode+'90_trace.json'))['runs'][36:]
    by = {v:{p:[] for p in PROFILES} for v in ('standard','receipt')}
    for (r,_,events),(rid,obs),(prior,control) in zip(islice(streams(archive,mode),36,None),trace['runs'],old,strict=True):
        check(rid==prior==r['run_id'],'identity')
        key = ('audit','current')
        for (t,batch),(lag,a,b,c,d),old_row in zip(slices(events,DENSE),obs,control,strict=True):
            check(a==old_row[2] and (c==6 or (c==d and a==b)),'old calls')
            ans = pair(states,models['robust'],key,t,batch,SOURCES)
            check([code(z.possible) for z in ans]==[a,b] and
                  [leader(z) for z in ans]==[c,d],'replay')
        states.close(key)
        for j,k in enumerate(by):
            row = timeline(r,DENSE,[(v[0],v[1+j]) for v in obs])
            row['leaders'] = [v[3+j] for v in obs]
            by[k][r['profile']].append(row)
    result = {}
    for k,g in by.items():
        check(all(len(x)==72 for x in g.values()),'denominator')
        parts = {p:metrics(rows) for p,rows in g.items()}
        s = metrics([r for rows in g.values() for r in rows])
        result[k] = dict(s,profiles=parts,cut_passes=sum(len(v['cut']['pass_both']) for v in parts.values()),
               use_passes=sum(w['met'] for v in parts.values() for w in v['at_use']['classes']))
    return dict(mode=mode,selection=PIN,trace=sha(path),results=result)


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in MODES and flags in ([],['--write']),'mode')
    target = HERE/(mode+'90_fresh.json')
    with threadpool_limits(limits=1):
        output = reconstruct(data(Path(root)),mode,HERE/(mode+'90_extra.json'))
    if flags:
        write(target,output)
    else:
        match(output,read(target))
    for k,r in output['results'].items():
        print(mode,k,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),r['cut']['false_routine'],
              r['at_use']['wrong'],r['changes']['back']['latest'])
