"""Additional descriptive timing breakdown. No new trials."""
from statistics import median
import audit290t as audit


def breakdown():
    audit.audit()
    raw=audit.json.loads(audit.read('timing290t.json'))
    samples=audit.decode(raw['rows'].encode())
    ledger=audit.decode(audit.read('applications286.zb64'))['ledger']
    for n in (4096,65536):
        for changed in (0,1):
            rows=[dict(zip(raw['fields'],responses[1],strict=True))
                  for (_,responses),job in zip(samples,ledger,strict=True)
                  if job['n']==n and (job['mode']==6)==changed]
            print(n,'change',changed,len(rows))
            for stage in ('demand','begin','end'):
                print('before',stage,sum(r['received']<r[stage] for r in rows))
            print('before_mirror',sum(r['received']<r['mirror'] for r in rows))
            for stage in ('active','verified','send','received'):
                intervals=[r[stage]-r['activation'] for r in rows]
                over=sum(t>=min(r['left'],r['right']) for r,t in zip(rows,intervals))
                print(stage,round(median(intervals)/1000,1),over)


if __name__=='__main__':
    breakdown()
