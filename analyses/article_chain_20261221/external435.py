"""Public metadata only. Never fetch repositories, pull changes or file contents.

The XZ maintainer's account of the April platform closures and two explicit
routine explanations are fixed retrospective references, not model inputs.
The only persisted output is a summary with a digest of selected time marks.
"""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from trigger404a import fingerprint, query, require, utc

OWNER = 'Larhzu'
APRIL = {'2024-04-05','2024-04-12'}
PROJECTS = {'xz': (86,93,95), 'xz-java': (10,12,13)}
COMMENT = {214: (5083615483,'Closing due to no reply'),
           236: (5303784052,"I'm closing this because no reply")}
ALL = [('xz',214),('xz',236)] + [(r,i) for r in PROJECTS for i in PROJECTS[r]]


def get(repo,number,part):
    rows,more = query(f'repos/tukaani-project/{repo}/issues/{number}/{part}',{'per_page':100})
    require(not more and len({r['id'] for r in rows})==len(rows),'incomplete or duplicate ids')
    return rows


def marks():
    selected = []
    for repo,num in ALL:
        events = get(repo,num,'events')
        timeline = []
        for e in events:
            if e['event'] not in ('reopened','closed','merged'):
                continue
            if num not in COMMENT and e['created_at'][:10] not in APRIL:
                continue
            require(e['event']!='merged' and e['actor']['login']==OWNER,'attribution or merger')
            timeline.append((utc(e['created_at']),e['event'],e['id']))
        require(len(timeline)>0 and timeline==sorted(timeline,key=lambda t:t[0]),'missing or unordered')
        # Event order within a second is checked by lifecycle alternation
        # only for retrospective pairing. It does not imply online availability.
        require(len(timeline)%2==1 and all(e[1]==('reopened' if i%2 else 'closed')
                                            for i,e in enumerate(timeline)),'lifecycle mismatch')
        explained = None
        if num in COMMENT:
            require(len(timeline)==1 and repo=='xz','ordinary marker')
            cid,phrase = COMMENT[num]
            rows = get(repo,num,'comments')
            note, = [r for r in rows if r['id']==cid]
            require(note['user']['login']==OWNER and phrase in note['body']
                    and note['updated_at']==note['created_at'],'changed explanation')
            explained = utc(note['created_at'])
        for i in range(0,len(timeline),2):
            t,_,eid = timeline[i]
            prior = timeline[i-1][0] if i else None
            selected.append((repo,num,eid,t,prior,explained))
    return selected


def audit(rows):
    # The account, operation and destination state are constant.
    # The project, strictly earlier reopening and time ties are examined separately.
    counts,delays,groups = Counter(), Counter(), {}
    for repo,num,eid,t,prior,explanation in rows:
        role = int(num in COMMENT)
        counts['owner' if role else 'platform'] += 1
        counts[repo+('_owner' if role else '_platform')] += 1
        if role:
            counts['explanation_before'] += int(explanation<t)
            counts['explanation_tied'] += int(explanation==t)
        if prior is not None:
            require(t>=prior,'reopening after closure')
            delays[str(t-prior)] += 1
        for key,extra in (('project',False),('strict',prior is not None and prior<t),
                          ('allow_tie',prior is not None and prior<=t)):
            bucket = groups.setdefault(key,{}).setdefault((repo,extra),[0,0])
            bucket[role] += 1
    summary = {}
    for key,buckets in groups.items():
        # Count all cross-role pairs within a bucket. They share observations.
        summary[key] = dict(ceiling=sum(max(v) for v in buckets.values()),
                            opposite_pairs=sum(a*b for a,b in buckets.values()),
                            mixed_groups=sorted(v for v in buckets.values() if all(v)),
                            correct_with_zero_exclusions=[sum(v[i] for v in buckets.values()
                                                       if not v[1-i]) for i in range(2)])
    require(sum(counts[k] for k in ('owner','platform'))==len(rows)==12,'unexpected support')
    return dict(n=len(rows),selected=fingerprint(rows),counts=dict(counts),
                prior_gap_seconds=dict(delays),profiles=summary)


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--check']),'usage')
    data = audit(marks())
    if sys.argv[1:]:
        require(data==json.loads(Path(__file__).with_suffix('.json').read_bytes()),'metadata changed')
    print(json.dumps(data,sort_keys=True,indent=2))
