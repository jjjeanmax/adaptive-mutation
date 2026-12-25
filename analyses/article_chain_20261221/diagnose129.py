"""Additional descriptive checks on the two BPI projections after unblinding."""
from collections import Counter
import json
from pathlib import Path
import sys

from prepare129 import USE, freeze, record, read, granted, check, KINDS
from score129 import comparisons
import check129 as other


def run(folder):
    summary,decisions=freeze(folder)
    record('frozen129.json',summary,False)
    refs,_=comparisons(folder,decisions)
    c=Counter()
    parents=set()
    for meta,events in read(folder,'PermitLog'):
        parents.add(meta['id'])
        approvals={e.ref:e for e in events if any(granted(e,k) for k in KINDS)}
        for e in events:
            if e.activity!=USE:
                continue
            target=refs[e.ref][0]
            if target is None:
                continue
            check(target in approvals,'missing reference on permit')
            ok=approvals[target]
            guesses=decisions[e.ref][2]
            latest,prior,pool,lost,_=guesses
            c['known']+=1
            if latest and latest!=target:
                x=approvals[latest]
                c['wrong']+=1
                c['same_kind']+=x.activity.split(' FINAL_')[0]==ok.activity.split(' FINAL_')[0]
                c['same_role']+=x.role==ok.role
                c['later']+=x.at>ok.at
            c['lost_wrong_despite_prior_success']+=bool(lost and lost!=target and pool==target)
            c['prior_only']+=prior==target and pool!=target
    outside=Counter()
    for file in other.DOCUMENTS:
        for meta,events in read(folder,file):
            for e in events:
                if e.activity==USE and e.ref not in decisions:
                    outside[meta.get('Permit id')]+=1
                    c[file+'_present' if meta.get('Permit id') in parents else file+'_absent']+=1
    checks=other.tally(other.read_traces(folder/'PermitLog.gz','id'),
                       {k:other.read_traces(folder/(k+'.gz'),'Permit id') for k in other.DOCUMENTS})
    scored=json.loads((Path(__file__).parent/'result129.json').read_bytes())
    for name,group in [('InternationalDeclarations','claim'),('PrepaidTravelCost','advance'),('all','all')]:
        for m in ['latest','pool']:
            for outcome,n in checks['counts'][name][m].items():
                check(scored['groups'][group][m].get(outcome,0)==n,'independent count mismatch')
    return dict(other=checks,secondary=c,unmatched_parent_counts=sorted(outside.values()))


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    result=run(Path(sys.argv[1]))
    record('diagnosis129.json',result,len(sys.argv)==3)
    print(result['secondary'],result['unmatched_parent_counts'])
