"""Post-hoc calibration audit. No fitting, changes of threshold or new decisions."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
from score133 import s,a,m,require,z,HERE,sha
from phase_episode_age import Pattern,resolve


def update(out,which,q,truth,prob):
    # Probability in billionths, with precision of the rounding specified in the report.
    p=int(round(prob*10**9))
    hit=int(q==truth)
    out[which].update(n=1,correct=hit,sum_ppb=p,square_error=(p-hit*10**9)**2)


def tabulate(row,requests):
    ts,qs=z.stats.reference(row)
    data=defaultdict(Counter)
    profile=row.get('profile','all')
    for tick,when,tag,q,prob in requests:
        for name,label in (('request',qs[bisect_left(ts,tick)-1]),('scheduled',qs[bisect_right(ts,when)-1])):
            for bucket in ['all',profile] if profile!='all' else ['all']:
                for phase in ('any','q'+str(q)):
                    update(data,'/'.join([bucket,name,tag,phase]),q,label,prob)
    return data


def proposals(engine,source,codes,extra):
    pattern=Pattern()
    history=[]
    records=[]
    for msg,old,check in zip(m.messages(source,m.SHIFT),codes,extra,strict=True):
        head,snapshot=msg
        tick=head['tick']
        row=pattern.step(tick,head['events'],snapshot)
        p=engine.score(row,'observed').probabilities if row is not None else ()
        prev=old[3]
        values=resolve(prev,history,p)
        require(tuple(check)==values and pattern.valid,'replay mismatch')
        history=(history+[prev])[-5:]
        if not p or tick==4:
            continue
        t=tick*a.STEP-m.SHIFT
        peak=max(range(6),key=p.__getitem__)
        def record(tag,q):
            records.append((t,t+10*a.MS,tag,q,p[q]))
        record('peak',peak)
        if p[peak]>=.985:
            record('confident',peak)
        if prev==6:
            record('ambiguous',peak)
            if p[peak]>=.985:
                record('confident_ambiguous',peak)
            if values[2]!=6:
                record('restored',values[2])
        elif values[2]==6:
            record('retired',prev)
        elif prev in (1,4):
            record('kept',prev)
    return records


def audit(folder,archive,mode):
    stem=archive+'_'+mode+'133_trace'
    doc=z.read(stem)
    require(sha(HERE/(stem+'.json'))==z.read('pins133')[stem+'.json'] and
            m.pins(archive,mode)==doc['meta'],'pins')
    engine=m.GapModel(json.loads(m.fit.DEST.read_bytes())['weights'])
    items=[]
    for args,saved in zip(m.inputs(folder,archive,mode),doc['runs'],strict=True):
        source,codes,costs=args
        m.restore(saved,source,codes,costs)
        items.append(proposals(engine,source,codes,m.decode(saved[1])))
    reference=a.o.earlier.read(folder) if archive=='r04' else a.runs(folder,'r06')
    tables=defaultdict(Counter)
    for row,reqs in zip(reference,items,strict=True):
        for k,c in tabulate(row,reqs).items():
            tables[k].update(c)
    return dict(records=len(items),weights=m.WEIGHT,trace=sha(HERE/(stem+'.json')),tables=tables)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    require(flags in ([],['--write']) and mode in a.m.MODES,'arguments')
    for archive in a.SIZES:
        answer=audit(Path(folder),archive,mode)
        z.stats.write(archive+'_'+mode+'133_conditional',answer,flags)
        print(archive,mode,answer['tables']['all/request/restored/any'],flush=True)
