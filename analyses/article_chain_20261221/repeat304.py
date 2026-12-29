"""Prior snapshots for each build. Purpose is withheld from the observer."""
import json
import re
from collections import Counter
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor

from archive304 import (journal,selected,current,match,entries,ROOT,BASE,LAB,HERE,LIST,iso,fetch,
                        history,publications,require,write,digest,urlencode)
from predict304 import info,stamp,model,pubguess


def samples(cache,*,paired=False):
    dated = []
    text='Rebuild against new libmpg123t64.' if paired else 'No-change rebuild against libasound2t64'
    for month in ('March','April'):
        dated.extend(r for r in journal(cache,month) if r[3]=='xz')
        index = {(k,v):n for n,k,v in re.findall(
            r'<A HREF="(\d+)\.html"[^>]*>\[ubuntu/noble-proposed\] ([^ ]+) ([^ ]+) \(Accepted\)',
            (cache/(month+'.idx')).read_text('utf8'),re.I)}
        for msg in (cache/(month+'.txt')).read_text('utf8').split('\nFrom '):
            if ('Subject: [ubuntu/noble-proposed]' not in msg or '\nArchitecture: source\n' not in msg
                or text not in msg.split('-------------- next part')[0]):
                continue
            def field(key):
                return re.search('^'+key+r': (.+)$',msg,re.M)[1]
            from archive304 import parsedate_to_datetime,UTC
            day = parsedate_to_datetime(field('Date')).replace(tzinfo=UTC).isoformat()
            name,ver = field('Source'),field('Version')
            dated.append((day,name,ver,'sound',month,index.get((name,ver))))
    chosen = []
    for n in sorted(set(r[1] for r in dated if r[3]=='sound')):
        group = sorted(r for r in dated if r[1]==n)
        if paired:
            if [r[3] for r in group]==['xz','sound'] and group[1][0].startswith('2024-04-05'):
                chosen.extend(group)
            continue
        if ([r[3] for r in group]==['sound','xz','sound'] and
            group[0][0][:10]=='2024-03-12' and group[2][0][:10]=='2024-04-07' and
            group[1][0][:10] in ('2024-03-31','2024-04-01')):
            chosen.extend(group)
    require(len(chosen)==(46 if paired else 123) and all(r[5] for r in chosen),len(chosen))
    return chosen


def available(cache,row):
    cutoff,name,version,_,month,num = row
    prior=history(cache,row)
    source,jobs=current(cache,row)
    runs=[job for job in jobs if match(job,name,version,'amd64')]
    require(len(runs)<=1,(name,version,len(runs)))
    run=runs[0] if runs else {}
    at=run.get('date_first_dispatched')
    if at:
        require(stamp(cutoff)+1000000<stamp(at))
    return prior,run


def data(cache,paired=False):
    rows=samples(cache,paired=paired)
    width=2 if paired else 3
    def one(row):
        try:
            prev,job=available(cache,row)
            return ('prior' if prev else 'none',bool(job))
        except Exception as exc:
            print(row[1:3],type(exc).__name__,str(exc)[:155],flush=True)
            return 'missing'
    def sequence(i):
        return [one(row) for row in rows[i:i+width]]
    with ThreadPoolExecutor(4) as ex:
        print(Counter(v for group in ex.map(sequence,range(0,len(rows),width)) for v in group),
              flush=True)


if __name__=='__main__':
    data(Path(sys.argv[1]),'--paired' in sys.argv)
