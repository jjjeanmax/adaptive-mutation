"""Post-collection explanation of paired disagreements, using the observed prefix."""
from argparse import ArgumentParser
from bisect import bisect_left
from collections import Counter
import gzip
import json
from pathlib import Path


HERE=Path(__file__).resolve().parent


def audit(folder):
    examples=[]
    counts=Counter()
    for path in sorted(folder.glob('g*.json.gz')):
        with gzip.open(path,'rt',encoding='utf-8') as file:
            g=json.load(file)
        at={(mode,tick):row for arrived,mode,tick,issue,row in g['external']}
        times=[r[1] for r in g['source_reads']]
        for mode,t in at:
            if mode!='fit':continue
            for code in ('A','B'):
                learned,rule=(at[m,t]['point'][code] for m in ('fit','rule'))
                if learned==rule:continue
                i=bisect_left(times,t)-1
                src=None if i<0 else g['source_reads'][i]
                shapes=[] if src is None or t-src[0]>18_000_000 else sorted(
                    (r[2],r[3][4]) for r in src[3] if r[0]==code)
                target=[r for r in g['calls'] if r[1]==code and r[2]==3]
                present=any(r[5]<=t<r[6] for r in target)
                unknown=not present and any(r[4]<=t<r[7] for r in target)
                favoured='unknown' if unknown else 'learned' if int(present)==learned else 'rule'
                counts[favoured]+=1
                examples.append({'group':g['group'],'code':code,'tick_ns':t,'live_remaining_initial':shapes,
                                 'p':at['fit',t]['probability'][code],'learned':learned,'rule':rule,
                                 'has_target_any_time_in_session':bool(target),'correct':favoured})
    return {'correct_on_disagreement':dict(counts),'cases':examples}


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--qpc',action='store_true')
    print(json.dumps(audit(HERE/('measured_qpc' if parser.parse_args().qpc else 'measured')),sort_keys=True))
