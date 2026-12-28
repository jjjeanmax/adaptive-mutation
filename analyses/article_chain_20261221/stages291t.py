"""Descriptive decomposition of archived wall clocks, no experiment imports."""
from statistics import median
import audit291t as audit


def stages():
    audit.audit()
    raw=audit.json.loads(audit.read('timing291t.json'))
    samples=audit.decode(raw['rows'].encode())
    ledger=audit.decode(audit.read('applications286.zb64'))['ledger']
    for n in (4096,65536):
        for changed in (0,1):
            rows=[dict(zip(raw['fields'],responses[1],strict=True))
                  for (_,responses),job in zip(samples,ledger,strict=True)
                  if job['n']==n and (job['mode']==6)==changed and job['mode'] not in (4,5)]
            print(n,'change',changed,len(rows))
            for stage in ('active','admit','progress','seen','send','received'):
                intervals=[r[stage]-r['activation'] for r in rows]
                over=sum(t>=min(r['left'],r['right']) for r,t in zip(rows,intervals))
                print(stage,round(median(intervals)/1000,1),over)
            for r in rows:
                if r['accepted'] and r['received']>=r['finish']:
                    print('late acceptance',r['ticket'],r['received']-r['finish'],
                          'past retirement',r['received']-r['retired'])


if __name__=='__main__':
    stages()
