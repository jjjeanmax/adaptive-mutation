"""Audit only public event metadata. Never fetch PR contents, patches or identities separately."""
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
PROJECTS = ('trigger.dev', 'jsonhero-web')
DAY = 86400
# Numbers and times are public facts from the incident owner's report.
CLOCK = {2707:'15:27:50', 2706:'15:28:13', 2451:'15:30:51',
         2382:'15:31:10', 2482:'15:31:31'}
BATCH = (47,169,176,181,189,190,194,197,204,206,208)
CITED = [(0,i) for i in CLOCK] + [(1,i) for i in BATCH]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def utc(stamp):
    return int(datetime.strptime(stamp,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp())


START = utc('2025-11-25T00:00:00Z')
LEFT, RIGHT = START-30*DAY, START+31*DAY


def fingerprint(rows):
    return sha256(json.dumps(sorted(rows),separators=(',',':')).encode()).hexdigest()


def query(path, args):
    request = Request('https://api.github.com/'+path+'?'+urlencode(args),headers={
        'Accept':'application/vnd.github+json','User-Agent':'Lab02-public-event-audit'})
    with urlopen(request,timeout=25) as r:
        require(r.status==200,'HTTP status')
        return json.load(r),'rel="next"' in r.headers.get('Link','')


def search():
    cards = {}
    for p,repo in enumerate(PROJECTS):
        # One extra day of history before the first scored date.
        q = ('repo:triggerdotdev/'+repo+
             ' is:pr is:closed is:unmerged closed:2025-10-25..2025-12-25')
        info,more = query('search/issues',{'q':q,'per_page':100})
        require(not info['incomplete_results'] and not more,'incomplete search')
        require(info['total_count']==len(info['items']),'search count')
        for row in info['items']:
            require(row['state']=='closed' and row['pull_request']['merged_at'] is None,
                    'wrong status')
            require(row['repository_url'].lower().endswith('/triggerdotdev/'+repo),
                    'wrong repository')
            key = p,row['number']
            require(key not in cards,'duplicate search result')
            cards[key] = utc(row['closed_at'])
            require(LEFT-DAY<=cards[key]<RIGHT,'time window')
    return cards


def collect_events():
    seen = {}
    for p,i in CITED:
        endpoint = f'repos/triggerdotdev/{PROJECTS[p]}/issues/{i}/events'
        for page in range(1,21):
            data,more = query(endpoint,{'page':page,'per_page':100})
            for event in data:
                action = event['event']
                if action not in ('closed','reopened','merged'):
                    continue
                row = (p,i,action,utc(event['created_at']))
                require(seen.setdefault(event['id'],row)==row,'inconsistent event')
            if not more:
                break
        require(not more,'event pagination')
        time.sleep(0.18)
    return seen


def reference(p,i,t):
    def on_day(hms):
        return utc('2025-11-25T'+hms+'Z')
    if not p:
        return t==on_day(CLOCK[i])
    return on_day('15:32:43')<=t<=on_day('15:32:46')


def audit(cards,seen):
    summary = {}
    matched = set()
    for p,repo in enumerate(PROJECTS):
        m = Counter()
        for key in CITED:
            if key[0]!=p:
                continue
            marks = [(act,t) for a,b,act,t in seen.values() if (a,b)==key]
            closed = [t for act,t in marks if act=='closed']
            hits = [t for t in closed if reference(*key,t)]
            latest = bool(closed) and max(closed)==cards.get(key)
            m.update(named=1, closed_events=len(closed), in_search=int(key in cards),
                     reopened=sum(act=='reopened' for act,_ in marks),
                     merged=sum(act=='merged' for act,_ in marks),
                     multiple=int(len(closed)>1),unique_hit=int(len(hits)==1),
                     latest_equal=int(latest))
            if len(hits)==1 and hits[0]==cards.get(key) and latest:
                matched.add(key)
        summary[repo]=dict(m)
    return summary,matched


def repeated(times,width,lag):
    # Previous events exactly at the decision second are unavailable.
    return [any(lag<t-s<=width for s in times) for t in times]


def earlier(times,width,lag):
    # If all events arrive with delay lag, the receiver recognises a pair
    # only after the second event is available. Keep equal times unordered.
    signals = [t+lag for t,b in zip(times,repeated(times,width,0),strict=True) if b]
    points = sorted(set(signals))
    return dict(signal_seconds=len(points),
                after_first=sum(bool(points) and points[0]<t for t in times),
                after_second=sum(len(points)>1 and points[1]<t for t in times),
                seconds_to_first=(points[0]-min(times) if points else None))


def score(cards,matched):
    out = {}
    for p,repo in enumerate(PROJECTS):
        ordered = sorted((t,i) for (a,i),t in cards.items() if a==p)
        times = [t for t,i in ordered]
        def tag(t,i):
            if t<LEFT:
                return 'warmup'
            if t<START:
                return 'before'
            if t>=START+DAY:
                return 'after'
            return 'cited' if (p,i) in matched else 'other'
        groups = [tag(t,i) for t,i in ordered]
        incident = [t for t,g in zip(times,groups,strict=True) if g=='cited']
        data = dict(n=len(ordered), cited_seconds=len(set(incident)),
                    tied_cited=sum(v for v in Counter(incident).values() if v>1),
                    groups={g:groups.count(g) for g in ('warmup','before','after','other','cited')},
                    windows={})
        for width in (60,300):
            for lag in (0,60):
                flags = repeated(times,width,lag)
                data['windows'][f'{width}/{lag}'] = dict(
                    hits={g:sum(v for v,x in zip(flags,groups,strict=True) if x==g)
                          for g in ('before','after','other','cited')},
                    lead=earlier(incident,width,lag))
        out[repo]=data
    return out


def checks():
    require(repeated([0,0,60,61],60,0)==[False,False,True,True],'same second')
    require(repeated([0,60,61,361],300,60)==[False,False,True,True],'boundaries')
    require(not any(repeated([0,1,2,60,61],60,60)),'strict visibility')
    require(earlier([0,2,2,3,4],60,0)==dict(signal_seconds=3,after_first=2,
                                            after_second=1,seconds_to_first=2),'ties')
    require(earlier([0,2,2,3,4],60,1)['after_first']==1,'lag')
    require(len(CITED)==len(set(CITED))==16,'reference')


def main():
    checks()
    if sys.argv[1:]==['--offline']:
        print('Boundary checks only. No public metadata read.')
        return
    require(len(sys.argv)==1,'arguments')
    cards = search()
    seen = collect_events()
    evidence,matched = audit(cards,seen)
    aggregate = dict(card_sha256=fingerprint([(p,i,t) for (p,i),t in cards.items()]),
                     events_sha256=fingerprint([(event,*row) for event,row in seen.items()]),
                     events=evidence, scores=score(cards,matched))
    dest=ROOT/'results404a.json'
    if dest.exists():
        require(json.loads(dest.read_bytes())==aggregate,'public metadata changed')
    else:
        require(len(matched)==16,'review unmatched records before first publication')
        with dest.open('x',encoding='utf8',newline='\n') as f:
            json.dump(aggregate,f,indent=2,sort_keys=True)
            f.write('\n')
    print('Matched',len(matched),'of',len(CITED),'named events.',len(cards),'unique cards incl. warmup.')


if __name__=='__main__':
    main()
