"""Descriptive timing breakdown and deterministic boundary replay."""
from statistics import median
import audit291u as audit
from diagnostic291u import commit_copy


def stages():
    audit.audit()
    raw=audit.json.loads(audit.read('timing291u.json'))
    samples=audit.decode(raw['rows'].encode())
    ledger=audit.decode(audit.read('applications286.zb64'))['ledger']
    for n in (4096,65536):
        for changed in (0,1):
            rows=[dict(zip(raw['fields'],responses[1],strict=True))
                  for (_,responses),job in zip(samples,ledger,strict=True)
                  if job['n']==n and (job['mode']==6)==changed and job['mode'] not in (4,5)]
            print(n,'change',changed,len(rows))
            for stage in ('admit','progress','local_applied','published','send','received'):
                intervals=[r[stage]-r['activation'] for r in rows]
                over=sum(t>=min(r['left'],r['right']) for r,t in zip(rows,intervals))
                print(stage,round(median(intervals)/1000,1),over)
    for _,responses in samples:
        r=dict(zip(raw['fields'],responses[1],strict=True))
        if r['provisional']>r['accepted'] or r['accepted'] and r['received']>=r['finish']:
            print('ticket',r['ticket'],'accepted',r['accepted'],
                  'local',r['local_applied']-r['activation'],
                  'finish',r['finish']-r['activation'],'remote',r['received']-r['activation'])
        if r['ticket']==1066:
            # At equal resolution completion is strict, including equality.
            # Even a repeated active sample is insufficient at this boundary.
            ticket=r['ticket']
            audit.check(r['received']==r['finish'] and r['retired']>r['received'])
            audit.check(commit_copy(ticket,ticket,ticket,1)==r['accepted']==1)
            audit.check(r['progress']<=r['local_applied']<r['end'])


if __name__=='__main__':
    stages()
