"""Descriptive post-measurement decomposition. No rewritten clocks or new trials."""
from statistics import median
import audit289t as audit


def stages():
    audit.audit()
    raw=audit.json.loads(audit.read('timing289t.json'))
    samples=audit.decode(raw['rows'].encode())
    ledger=audit.decode(audit.read('applications286.zb64'))['ledger']
    for n in (4096,65536):
        for change in (False,True):
            rows=[dict(zip(raw['fields'],answers[1],strict=True))
                  for (_,answers),job in zip(samples,ledger,strict=True)
                  if job['n']==n and job['mode'] not in (4,5) and (job['mode']==6)==change]
            audit.check(len(rows)==(64 if change else 192))
            print(n,'change',change,'n',len(rows))
            for end in ('active','verified','send','received'):
                intervals=[r[end]-r['activation'] for r in rows]
                over=sum(t>=min(r['left'],r['right']) for r,t in zip(rows,intervals))
                print(end, 'median_us', round(median(intervals)/1000,1), 'past_budget',over)
            late=sum(r['received']>=r['end'] for r in rows)
            only=sum(r['received']>=r['end'] and
                     r['received']-r['activation']<min(r['left'],r['right']) for r in rows)
            print('not_before_end',late,'end_only',only)


if __name__=='__main__':
    stages()
