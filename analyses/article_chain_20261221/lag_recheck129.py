"""Post hoc comparison of receipt order and causal reordering.

Only events already visible before the request are eligible. No watermark,
time of next delivery or actual source-to-probe latency is inferred.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

from prepare129 import USE, read, check, record
from document129 import current, updates, Document
from score129 import outcome, basis
from lag129 import SHIFTS, perturb


def compare(folder):
    tally=defaultdict(Counter)
    old=json.loads((Path(__file__).parent/'lag129_result.json').read_bytes())['results']
    for name,prefix,field in [('PrepaidTravelCost','Request For Payment','Rfp_id'),
                              ('InternationalDeclarations','Declaration','id')]:
        for meta,rows in read(folder,name):
            doc=Document(meta['Permit id'],meta[field],prefix)
            history=[]
            for e in rows:
                kind=updates(e,prefix)
                if kind=='use':
                    target,_,_=basis(rows,prefix,e.at)
                    expected=None
                    if target:
                        submission=max((a for a in rows if a.at<e.at and
                                        a.activity==prefix+' SUBMITTED by EMPLOYEE'),key=lambda a:a.at)
                        expected=(submission.ref,target)
                    for delay in SHIFTS:
                        for mode in ('all','approval','revisions'):
                            trace=perturb(history,delay,mode)
                            available={ref for t,k,ref in trace if t<e.at}
                            eligible=[item for item in history if item[2] in available]
                            direct=current(doc,trace,e.at)
                            ordered=current(doc,eligible,e.at)
                            c=tally[f'all_{mode}_{delay}']
                            before=outcome(expected,direct)
                            after=outcome(expected,ordered)
                            c['was_'+before]+=1
                            c[after]+=1
                            c[before+'_'+after]+=1
                            if before=='wrong':
                                c['unchanged_after_reorder']+=direct==ordered
                                c['submission_pending']+=expected[0] not in available
                                c['approval_pending']+=expected[1] not in available
                if kind:
                    history.append((e.at,kind,e.ref))
    for k,row in tally.items():
        for label in ('matched','wrong','unresolved','unknown'):
            check(row['was_'+label]==old[k].get(label,0),'receipt order changed')
    return tally


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory and optional --write')
    result=compare(Path(sys.argv[1]))
    record('lag_recheck129_result.json',result,len(sys.argv)==3)
    print({k:v for k,v in result.items() if v['was_wrong'] or v['wrong']})
