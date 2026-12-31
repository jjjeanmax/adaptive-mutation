"""Cross-check archived ReleaseEvents against direct release cards, post hoc."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import sys
import time
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from release397d import TIMES, DELAYS, JOB, fetch
from release397e import utc, check


def load(cohort):
    known = json.loads((HERE/'results397d.json').read_text('utf8'))['observations']
    cards = {}
    for ver in sorted(cohort):
        if ver in known:
            cards[ver] = [known[ver]['github'], known[ver]['posted']]
            continue
        status, meta = fetch(JOB+ver)
        if meta is not None:
            check(not meta['draft'] and meta['tag_name']=='cli-v'+ver and
                  meta['html_url']=='https://github.com/bitwarden/clients/releases/tag/cli-v'+ver)
        cards[ver] = [status,None if meta is None else meta.get('published_at')]
        time.sleep(0.35)
    return cards


def score(base, cards):
    times=base['inputs']['times']
    check(set(cards)==set(times))
    seen={}
    verdict={}
    for ver,(status,iso) in cards.items():
        events = base['results']['versions'][ver]['release_ms']
        delta = (utc(times[ver])-utc(iso))//timedelta(milliseconds=1) if iso else None
        seen[ver]=dict(status=status,lead_ms=delta,recorded=bool(events),
                       offset_ms=None if delta is None or not events else delta-max(events))
    for k,group in [('controls',set(TIMES)-{'2026.4.0'}),('affected',{'2026.4.0'}),
                    ('rest',set(times)-set(TIMES)),('all',set(times))]:
        for d in DELAYS:
            rows = [seen[v] for v in group]
            pos = {v for v in group if seen[v]['lead_ms'] is not None and
                   seen[v]['lead_ms']>1000*(d+1)}
            secondary = {v for v in group if
                         base['results']['versions'][v]['signal'][str(d)]['release']}
            verdict[f'{k}/{d}']=dict(n=len(rows),direct=len(pos),feed=len(secondary),
                both=len(pos & secondary),direct_only=len(pos-secondary),
                feed_only=len(secondary-pos),no_evidence=len(group-pos-secondary))
    return dict(summary=verdict, matched=seen)


if __name__=='__main__':
    base=json.loads((HERE/'results397e.json').read_text('utf8'))
    path=HERE/'cards397e.json'
    if sys.argv[1:]==['--fetch']:
        if path.exists():
            raise FileExistsError(path)
        cards=load(base['inputs']['times'])
        review=score(base,cards)
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(dict(cards=cards,review=review),f,sort_keys=True,indent=1)
            f.write('\n')
    elif not sys.argv[1:]:
        data=json.loads(path.read_text('utf8'))
        review=score(base,data['cards'])
        check(review==data['review'])
    else:
        raise ValueError('command')
    print({k:v for k,v in review['summary'].items() if k.startswith('all/')})
    print([(k,v['status'],v['lead_ms'],v['offset_ms']) for k,v in review['matched'].items()])
