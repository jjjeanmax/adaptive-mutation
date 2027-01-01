"""Cross-system publication audit. Download metadata only, never release files."""
from datetime import datetime, timezone
from pathlib import Path
import json
import socket
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import xmlrpc.client

from urllib.parse import quote
q1="""SELECT toString(event_type) AS kind, created_at, if(event_type='ReleaseEvent',release_tag_name,ref) AS tag
FROM github_events
WHERE repo_name='ultralytics/ultralytics' AND created_at >= '2024-12-01 00:00:00' AND created_at < '2024-12-11 00:00:00'
AND (event_type='ReleaseEvent' OR (event_type IN ('CreateEvent','DeleteEvent') AND ref_type='tag'))
ORDER BY created_at,kind,tag LIMIT 200 FORMAT JSON"""
q2="""SELECT date, version, sum(count) AS num
FROM datasets.clickpy_pypi_downloads_per_day_by_version
WHERE project='ultralytics' AND date>='2024-12-01' AND date<'2024-12-12'
AND version IN ('8.3.40','8.3.41','8.3.42','8.3.43','8.3.44','8.3.45','8.3.46','8.3.47','8.3.48')
GROUP BY date,version ORDER BY date,version LIMIT 120 FORMAT JSON"""
def link(q):return 'https://play.clickhouse.com/?user=play&query='+quote(q)
q5="""SELECT created_at, number, merged_at, extract(title, '8[.]3[.][0-9]+') AS v
FROM github_events
WHERE repo_name='ultralytics/ultralytics' AND created_at >= '2024-12-01 00:00:00' AND created_at < '2024-12-11 00:00:00'
AND event_type='PullRequestEvent' AND action='closed' AND merged=1 AND v != ''
ORDER BY created_at,number LIMIT 100 FORMAT JSON"""

VERSIONS = ["8.3." + str(i) for i in range(40,49)]
KNOWN = [41,42,45,46]
CONTESTED = [43,44]
OUT = Path(__file__).with_suffix('.json')


def require(ok):
    if not ok:
        raise ValueError("Check source coverage or conflicting metadata")


def stamp(s):
    return int(datetime.fromisoformat(s).replace(tzinfo=timezone.utc).timestamp())


def fetch(url, optional=False):
    try:
        with urlopen(Request(url, headers={"User-Agent":"Lab02-metadata/1"}),timeout=30) as f:
            raw = f.read(5000001)
            require(len(raw)<=5000000)
            return json.loads(raw)
    except HTTPError as exc:
        if exc.code == 404 and optional:
            return None
        raise


def registry():
    results = {v:[] for v in VERSIONS}
    serial = 26306000
    for _ in range(3):
        with xmlrpc.client.ServerProxy("https://pypi.org/pypi") as p:
            records = p.changelog_since_serial(serial)
        require(len(records)==50000)
        for name,v,t,a,k in records:
            require(k>serial)
            serial = k
            if name == "ultralytics" and v in results:
                results[v].append((t,a.split()[0],k))
        if serial >= 26458997:
            break
        time.sleep(2)
    require(serial == 26458997)
    return results


def live():
    socket.setdefaulttimeout(45)
    files = registry()
    tags, days, merges = [fetch(link(q))["data"] for q in (q1,q2,q5)]
    require(len(tags)<200 and len(days)<120 and len(merges)<100)
    osv = fetch('https://api.osv.dev/v1/vulns/PYSEC-2024-154')
    affected = {v for a in osv['affected'] if a['package']['name']=='ultralytics'
                for v in a['versions']}
    require(affected=={"8.3."+str(i) for i in KNOWN + CONTESTED})
    result = {}
    for v in VERSIONS:
        series = files[v]
        first = min(t for t,a,k in series if a=="add")
        require(sum(a=="new" for _,a,_ in series)==1)
        f = fetch(f"https://pypi.org/pypi/ultralytics/{v}/json",True)
        if f is not None:
            require(min(stamp(a['upload_time_iso_8601']) for a in f['urls'])==first)
        events = [(stamp(x["created_at"]),x["kind"]) for x in tags if x["tag"]=='v'+v]
        merged = [stamp(x['created_at']) for x in merges if x["v"]==v]
        delta = lambda t: t-first
        result[v] = dict(
            first_file_utc=datetime.fromtimestamp(first,timezone.utc).isoformat(),
            registrations=sum(a=="new" for _,a,_ in series),
            files=sum(a=="add" for _,a,_ in series),
            removals_s=[delta(t) for t,a,k in series if a=="remove"],
            markers_s=[[delta(t),kind] for t,kind in events],
            merged_s=list(map(delta,merged)),
            download_days=len({x['date'] for x in days if x['version']==v and int(x['num'])>0}),
            json_present=f is not None)
    return result


def feature(a,cut):
    # At a given cut, never borrow a release or a merge just from the future.
    tag = published = False
    for t,kind in a['markers_s']:
        if t+1 > cut:
            continue
        if kind == 'DeleteEvent':
            tag = published = False
        elif kind == 'CreateEvent':
            tag, published = True, False
        else:
            require(kind == 'ReleaseEvent')
            published = True
    return (int(tag),int(published),int(any(t+1<=cut for t in a['merged_s'])))


def score(data):
    require(set(data)==set(VERSIONS))
    groups = {"agreed":KNOWN, "comparison":[40,47,48], "disputed":CONTESTED,
              "pysec":KNOWN+CONTESTED, "outside_snyk":[40,43,44,47,48]}
    scores = {}
    for tag,items in groups.items():
        rows = [data["8.3."+str(i)] for i in items]
        require(all(a["registrations"]==1 and a["files"]==2 and a["download_days"]>0 for a in rows))
        counts = {}
        for cut in (-.25,-5.25,float('inf')):
            counts[str(cut)]=list(map(sum,zip(*(feature(a,cut) for a in rows))))
        scores[tag] = dict(n=len(items),signals=counts)
    return scores


if __name__=="__main__":
    require(sys.argv[1:] in ([],["--collect"],["--verify"]))
    collect = sys.argv[1:]==["--collect"]
    if collect:
        require(not OUT.exists())
    data = live() if sys.argv[1:] else json.loads(OUT.read_text("utf8"))["versions"]
    doc = dict(versions=data,score=score(data))
    if collect:
        with OUT.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,indent=1,sort_keys=True)
            f.write("\n")
    require(doc==json.loads(OUT.read_text('utf8')))
    print(doc['score'])
