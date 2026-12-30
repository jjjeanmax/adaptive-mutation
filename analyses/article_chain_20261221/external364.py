"""Only public historical metadata. No git checkout or package download."""
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
from pathlib import Path
import urllib.parse
import urllib.request

HERE = Path(__file__).resolve().parent
SQL = """SELECT id,repo_name,number,event_type,action,created_at,actor_login='dependabot[bot]' AS db,head_ref,ref FROM github_events WHERE created_at>='2026-03-29' AND created_at<'2026-05-01' AND ((repo_name='slord399/discord_webhook_proxy' AND number IN (184,199)) OR (repo_name='quantcdn/quant-ts-client' AND (number IN (130,133) OR ref LIKE '%v3/axios-1.14.%'))) AND event_type IN ('PullRequestEvent','CreateEvent') ORDER BY created_at,id FORMAT JSONEachRow"""
EVENTS = 'https://play.clickhouse.com/?user=play&query=' + urllib.parse.quote(SQL)
ADVISORY = 'https://api.osv.dev/v1/vulns/MAL-2026-2307'
TIMES = 'https://registry.npmjs.org/axios'
PIN = 'a52384cce73406f2bedfc2b39f7add40c3f4f29aac82609110e517d50ad73fdd'


def require(ok):
    if not ok:
        raise ValueError('archival fields changed, inspect separately')


def read(url, limit):
    req = urllib.request.Request(url,headers={'User-Agent':'Lab02-published-event-comparison'})
    with urllib.request.urlopen(req,timeout=12) as res:
        require(res.status == 200 and res.geturl().startswith('https://'))
        data = res.read(limit+1)
        require(len(data) <= limit)
        return data


def utc(t):
    return datetime.fromisoformat(t.replace('Z','+00:00')).astimezone(timezone.utc)


def compare():
    data = read(EVENTS, 100000)
    require(sha256(data).hexdigest() == PIN)
    events = [json.loads(x) for x in data.splitlines()]
    require(len(events) == len(set(str(r['id']) for r in events)) == 12)
    info = json.loads(read(ADVISORY,500000))
    require(info['id'] == 'MAL-2026-2307')
    versions = sorted({v for r in info['affected'] if r['package']['name']=='axios'
                       and r['package']['ecosystem']=='npm' for v in r['versions']})
    require(versions == ['0.30.4','1.14.1'])
    bulletin = utc(info['published'])
    require(bulletin == utc('2026-03-31T03:15:49Z'))
    times = json.loads(read(TIMES,10000000))['time']
    # Socket timeline for the dependency, NOT a report delivered to the bot.
    scanner = utc('2026-03-31T00:05:41Z')
    release = utc(times['1.14.1'])
    require(release == utc('2026-03-31T00:21:58.168Z'))
    earliest = max(scanner,release)
    def tick(r):
        return datetime.fromisoformat(r['created_at']).replace(tzinfo=timezone.utc)
    def seconds(delta):
        return delta/timedelta(seconds=1)
    pairs = []
    for arm,nums,alternative in [('open',(133,130),'1.14.0'),('merge',(184,199),'1.15.1')]:
        cases = []
        for n,v in zip(nums,('1.14.1',alternative),strict=True):
            rows = [r for r in events if int(r['number']) == n]
            require(all(r['db']==1 and r['event_type']=='PullRequestEvent'
                        and r['head_ref'].endswith('/axios-'+v) for r in rows))
            if arm=='open':
                start, = [r for r in rows if r['action']=='opened']
                other, = [r for r in events if r['ref']==start['head_ref']
                          and r['event_type']=='CreateEvent' and r['db']==1]
                require(other['repo_name']==start['repo_name'] and tick(start)==tick(other))
                stop=start
            else:
                start,other = [r for r in rows if r['action']=='labeled']
                stop, = [r for r in rows if r['action']=='merged']
                require(tick(start)==tick(other) and tick(stop)>tick(start))
            require(utc(times[v])<=tick(start))
            item = dict(number=n,version_from_ref=v,listed=v in versions,
                        marker_utc=tick(start).isoformat(),event_utc=tick(stop).isoformat())
            if arm=='merge':
                item['marker_to_merge_s']=seconds(tick(stop)-tick(start))
            if v in versions:
                item['osv_published_after_event_s']=seconds(bulletin-tick(stop))
                item['conditional_matching_budget_s']=seconds(tick(stop)-earliest)
            cases.append(item)
        require(len({r['repo_name'] for r in events if int(r['number']) in nums})==1)
        pairs.append(dict(endpoint=arm,cases=cases))
    return dict(events_sha256=PIN,osv=info['id'],listed_versions=versions,
                published=info['published'],dependency_flag_utc=scanner.isoformat(),
                releases={v:times[v] for v in ('1.14.0','1.14.1','1.15.1')},pairs=pairs)


if __name__ == '__main__':
    data=compare()
    path=HERE/'external364.json'
    if path.exists():
        require(json.loads(path.read_bytes())==data)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=1,sort_keys=True)
            f.write('\n')
    print(data['pairs'])
