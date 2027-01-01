"""SAP CAP. Public metadata only. Compare a rolling release plan with its final text."""
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from urllib.request import Request, urlopen

GH = "https://api.github.com/repos/cap-js/cds-dbs/"
META = "https://raw.githubusercontent.com/cap-js/cds-dbs/"
DAY = "2026-04-29"
NAMES = ("db-service", "sqlite", "postgres", "hana")
# The first old head is linked on PR 1586 immediately before the first forced update.
FIRST = "6f0d56d501d2f09785867363aa3a02b6f9c8f60b"
DEST = Path(__file__).with_suffix(".json")


def check(ok, where):
    if not ok:
        raise ValueError(where)


def fetch(url):
    with urlopen(Request(url, headers={"User-Agent": "Lab02-public-metadata-review"}), timeout=20) as r:
        data = r.read(2000001)
        check(len(data) <= 2000000 and r.url == url and r.status == 200, "metadata")
    return json.loads(data)


def ms(s):
    t = datetime.fromisoformat(s)
    check(t.utcoffset().total_seconds() == 0, "timestamp")
    return (t-datetime(2026, 4, 29, tzinfo=timezone.utc)) // timedelta(milliseconds=1)


def manifest(commit):
    check(re.fullmatch("[0-9a-f]{40}",commit), "revision")
    info = fetch(META+commit+"/.release-please-manifest.json")
    check(set(info) == set(NAMES), "manifest names")
    return info


def history():
    stages = {"head": [], "merged": [], "notice": [], "backdated": []}
    for pr in (1586,1591):
        info = fetch(GH+f"pulls/{pr}")
        events = fetch(GH+f"issues/{pr}/events?per_page=100")
        check(len(events)<100, "events page")
        updates = [(ms(e["created_at"]),e["commit_id"]) for e in events
                   if e["event"] == "head_ref_force_pushed"]
        check(len(updates) == (2 if pr==1586 else 0), "explicit head updates")
        origin = FIRST if pr == 1586 else info["head"]["sha"]
        edits = [(ms(info["created_at"]),origin)]+updates
        check(edits[-1][1] == info["head"]["sha"] and edits == sorted(edits), "head")
        docs = [(t,manifest(sha)) for t,sha in edits]
        stages["head"].extend(docs)
        merged = manifest(info["merge_commit_sha"])
        check(merged == docs[-1][1] and docs[-1][0]<ms(info["merged_at"]), "version at merge")
        stages["merged"].append((ms(info["merged_at"]),merged))
        comments = fetch(GH+f"issues/{pr}/comments?per_page=100")
        check(len(comments)<100, "notices page")
        notice, = [c for c in comments if "Created releases:" in c["body"]]
        check(notice["created_at"] == notice["updated_at"], "edited announcement")
        named = dict(re.findall(r"\[([a-z-]+)-v([0-9.]+)\]",notice["body"]))
        check(named == merged and ms(info["merged_at"])<ms(notice["created_at"]), "notice")
        stages["notice"].append((ms(notice["created_at"]),named))
        # Deliberately invalid negative control. Never used by the online rule.
        stages["backdated"].append((edits[0][0],merged))
    return stages


def predict(stages, row, lead, drop=None):
    name, v, t = row
    # Treat GitHub's published seconds conservatively as one-second intervals.
    available = [(at, versions) for j,(at,versions) in enumerate(stages)
                 if j != drop and at + 1000 <= t-lead]
    return not available or available[-1][1][name] != v


def labels():
    info = fetch(GH+"security-advisories/GHSA-pvw4-cvr4-97p8")
    oracle = {}
    for item in info["vulnerabilities"]:
        name = item["package"]["name"].removeprefix("@cap-js/")
        check(item["vulnerable_version_range"].startswith("= ")
              and item["patched_versions"].startswith(">="), "advisory")
        oracle[name,item["vulnerable_version_range"][2:]] = "affected"
        oracle[name,item["patched_versions"][2:]] = "patched"
    check(len(oracle)==6, "six exact labels")
    return oracle


def alerts(rows, local):
    if local:
        return score_titles(rows, frozen_titles())
    issue = fetch(GH+"issues/1588")
    events = fetch(GH+"issues/1588/events?per_page=100")
    check(len(events)<100, "issue history")
    changes = [(ms(e["created_at"]),e["rename"]["from"],e["rename"]["to"])
               for e in events if e["event"] == "renamed"]
    check(len(changes)==2 and changes[0][2]==changes[1][1] and changes[1][2]==issue["title"],
          "changes to the title")
    titles = [(ms(issue["created_at"]),changes[0][1])]
    titles.extend((t,after) for t,_,after in changes)
    exact = re.compile(r"\b(cap-js/[a-z-]+)(?:@| v)([0-9.]+)")
    return score_titles(rows,[(t,[(k.split("/")[1],v) for k,v in exact.findall(txt)]) for t,txt in titles])


def score_titles(rows, titles):
    flags = {k:[] for k in ("at_time","backdated","project")}
    for name,v,t in rows:
        known = [title for at,title in titles if at+1000<=t-250]
        flags["at_time"].append(bool(known and (name,v) in known[-1]))
        flags["backdated"].append(bool(known and (name,v) in titles[-1][1]))
        flags["project"].append(bool(known))
    return flags,titles


def frozen_titles():
    return [(ms("2026-04-29T12:04:18Z"),[("sqlite","2.2.2")]),
            (ms("2026-04-29T12:46:59Z"),[]),
            (ms("2026-04-30T14:49:18Z"),[("sqlite","2.2.2"),("db-service","2.10.1"),("postgres","2.2.2")])]


def frozen():
    # Selected public facts for an independent, offline arithmetic check.
    def m(t):
        return ms(DAY+"T"+t+"Z")

    def pack(a,b,c,d):
        return dict(zip(NAMES,(a,b,c,d),strict=True))

    old = pack('2.10.0','2.3.0','2.2.1','2.7.1')
    previous = pack('2.10.1','2.3.0','2.2.2','2.7.2')
    fixed = pack('2.11.0','2.4.0','2.3.0','2.8.0')
    start = ms("2026-04-28T11:03:01Z")
    stages = {"head":[(start,old),(m("12:57:16"),old),(m("13:37:21"),previous),(m("13:44:27"),fixed)],
              "merged":[(m("13:38:48"),previous),(m("13:45:34"),fixed)],
              "notice":[(m("13:39:35"),previous),(m("13:46:35"),fixed)],
              "backdated":[(start,previous),(m("13:44:27"),fixed)]}
    rows = [('sqlite','2.2.2',m('11:25:47.756')),('db-service','2.10.1',m('12:14:00.709')),
            ('postgres','2.2.2',m('12:14:00.759')), ('db-service','2.11.0',m('13:46:43.548')),
            ('sqlite','2.4.0',m('13:46:46.700')),('postgres','2.3.0',m('13:46:50.051')),
            ('hana','2.8.0',m('13:46:53.272'))]
    return rows, stages


def live():
    rows = []
    for name in NAMES:
        metadata = fetch("https://registry.npmjs.org/@cap-js/"+name)
        rows.extend((name,v,ms(t)) for v,t in metadata["time"].items()
                    if v not in {"created","modified"} and t.startswith(DAY+"T"))
    rows.sort(key=lambda r:r[2])
    stages = history()
    return rows, stages


def measure(local):
    rows, stages = frozen() if local else live()
    decisions = {}
    for lead in (250,5000,30000,75000,120000,150000):
        for kind,snapshots in stages.items():
            decisions[f"{kind}_{lead}"] = [predict(snapshots,r,lead) for r in rows]
    for kind in ("head","merged","notice"):
        # A silently lost latest snapshot and an independently known gap differ.
        snapshots = stages[kind]
        decisions["drop_last_"+kind] = [predict(snapshots,r,250,len(snapshots)-1) for r in rows]
    warning, titles = alerts(rows, local)
    decisions.update({"alert_"+k:v for k,v in warning.items()})
    oracle = ({r[:2]: "affected" if i<3 else "patched" for i,r in enumerate(rows[:6])}
              if local else labels())
    check(len(rows)==7 and set(oracle) <= {r[:2] for r in rows}, "coverage")
    y = [oracle.get(r[:2],"unjudged") for r in rows]
    check(y.count("affected")==y.count("patched")==3, "groups")
    groups = ("affected","patched","unjudged")
    counts = {name:[sum(b for b,g in zip(pred,y,strict=True) if g==k) for k in groups]
              for name,pred in decisions.items()}
    offsets = {}
    for kind in ("head","merged","notice"):
        offsets[kind] = {}
        for k in groups:
            deltas = []
            for (name,v,t),g in zip(rows,y,strict=True):
                if g!=k:
                    continue
                times = [at for at,doc in stages[kind] if doc[name]==v]
                deltas.append(t-min(times) if times else None)
            offsets[kind][k] = deltas
        for lead in (250,5000,30000,75000,120000,150000):
            scalar = [sum(x is None or x<lead+1000 for x in offsets[kind][k]) for k in groups]
            check(scalar==counts[f"{kind}_{lead}"], "first appearance against current plan")
    check(counts["backdated_250"]==[1,0,0] and counts["merged_250"]==[3,0,0], "control")
    check(counts["drop_last_merged"]==[3,3,1], "silent loss")
    check([k[2] for k in rows][2]-rows[1][2]==50, "two registrations")
    check(counts["alert_at_time"]==[0,0,0] and counts["alert_backdated"]==[2,0,0]
          and counts["alert_project"]==[2,3,1], "title control")
    return dict(observations=sha256(json.dumps([rows,stages],sort_keys=True).encode()).hexdigest(),
                day=DAY, group_order=groups, n=[y.count(k) for k in groups],
                registration_minus_first_evidence_ms=offsets, flags=counts,
                affected_registration_minus_issue_ms=[t-titles[0][0] for (_,_,t),g in zip(rows,y,strict=True) if g=="affected"],
                first_rename_after_last_affected_ms=titles[1][0]-rows[2][2],
                end_of_source_second_delay_ms=1000)


if __name__=="__main__":
    check(sys.argv[1:] in (["--verify"],["--collect"],["--offline"]), "mode")
    doc = json.dumps(measure(sys.argv[1]=="--offline"),sort_keys=True,indent=1)+"\n"
    if sys.argv[1]=="--collect":
        with DEST.open("x",encoding="utf-8",newline="\n") as f:
            f.write(doc)
    check(DEST.read_text(encoding="utf-8")==doc, "snapshot changed")
    print("SAP CAP, seven events, six external labels, timing and loss comparisons verified")
