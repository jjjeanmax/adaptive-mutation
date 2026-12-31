"""Fixed 17 August 2022 incident. Read historical updates, output counts only.

RIPE RIS, RFC 6396, RFC 8050. Only exact IPv4 unicast announcements in the
classic UPDATE NLRI field are considered. No server, router or live paths.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture381 import ContextHistory, check, digest, LABELS

KEY = bytes.fromhex("182cebd8")
HISTORY = ("https://stat.ripe.net/data/routing-history/data.json?resource=44.224.0.0/11"
           "&starttime=2022-08-10T00:00:00&endtime=2022-08-13T08:00:00"
           "&min_peers=1&include_first_hop=true")
SITES = ("01","11","15")
FILES = (("1935","1940"),("2305","2310"))


def fetch(url, max_size):
    with urlopen(url,timeout=40) as h:
        raw = h.read(max_size+1)
    check(len(raw)<=max_size,"unexpected download size")
    return raw


def historical():
    rows = json.loads(fetch(HISTORY, 4_000_000))
    check(rows["status"]=="ok" and rows["data"]["time_granularity"]==28800,
          "historical resolution changed")
    by_day, summary = [], []
    for day in (10,11,12,13):
        now = f"2022-08-{day}T00:00:00"
        pairs = set()
        for row in rows["data"]["by_origin"]:
            link = tuple(map(int,row["origin"].split()))
            check(len(link)==2,"bad history")
            for p in row["prefixes"]:
                if p["prefix"]=="44.224.0.0/11" and any(
                    z["starttime"]<=now<=z["endtime"] and z["full_peers_seeing"]>=1
                    for z in p["timelines"]):
                    pairs.add(link)
        check(bool(pairs), "empty prior")
        by_day.append((int(datetime.fromisoformat(now).replace(tzinfo=timezone.utc).timestamp()),
                       [(str(i),v) for i,v in enumerate(sorted(pairs))]))
        summary.append({"n":len(pairs),"sha":digest(sorted(pairs))})
    return ContextHistory(by_day), summary


def exact(payload, addpath):
    i = 0
    while i<len(payload):
        i += 4 if addpath else 0
        check(i<len(payload) and payload[i]<=32, "invalid NLRI")
        size = 1+(payload[i]+7)//8
        check(i+size<=len(payload),"truncated prefix")
        if payload[i:i+size]==KEY:
            return True
        i += size
    return False


def decode(attrs,width):
    result = []
    i = 0
    paths = 0
    while i<len(attrs):
        f,code = attrs[i:i+2]
        sz = 2 if f&16 else 1
        n = int.from_bytes(attrs[i+2:i+2+sz],"big")
        i += 2+sz
        raw = attrs[i:i+n]
        check(n==len(raw),"short attribute")
        i += n
        if code==17 and width==2:
            return None
        if code!=2:
            continue
        paths += 1
        j = 0
        while j<len(raw):
            kind,count = raw[j:j+2]
            j += 2
            if kind!=2 or count==0:
                return None
            for _ in range(count):
                check(j+width<=len(raw),"short segment")
                num = int.from_bytes(raw[j:j+width],"big")
                j += width
                if num==23456:
                    return None
                if not result or num!=result[-1]:
                    result.append(num)
    return tuple(result) if result and paths==1 else None


def announcements(raw,site,minute):
    label = datetime.strptime("20220817"+minute,"%Y%m%d%H%M").replace(tzinfo=timezone.utc)
    lo = int(label.timestamp())
    data = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(96_000_001)
    check(len(data)<=96_000_000,"unexpected archive size")
    # Skip unrelated frames without materializing any routes in them.
    pos, skipped = 0,Counter()
    events = []
    while pos<len(data):
        t,family,kind,n = struct.unpack_from(">IHHI",data,pos)
        pos += 12
        end = pos+n
        check(end<=len(data),"truncated MRT file")
        if data.find(KEY,pos,end)<0:
            pos = end
            continue
        buf = data[pos:end]
        pos = end
        if not lo<=t<lo+300:
            skipped["outside"]+=1
            continue
        if family not in (16,17) or kind not in (1,4,8,9):
            skipped["unsupported"]+=1
            continue
        if family==17:
            buf = buf[4:]
        width = 4 if kind in (4,9) else 2
        afi = int.from_bytes(buf[2*width+2:2*width+4],"big")
        check(afi in (1,2), "unknown peer family")
        start = 2*width+4
        size = 4 if afi==1 else 16
        peer = (site,buf[:width].lstrip(b"\0"),buf[start:start+size])
        msg = buf[start+2*size:]
        check(len(msg)>=19 and msg[:16]==b"\xff"*16 and
              len(msg)==int.from_bytes(msg[16:18],"big"), "bad BGP header")
        if msg[18]!=2:
            continue
        j = 21+int.from_bytes(msg[19:21],"big")
        k = j+2+int.from_bytes(msg[j:j+2],"big")
        check(k<=len(msg),"bad lengths")
        if exact(msg[k:],kind in (8,9)):
            events.append((t,peer,decode(msg[j+2:k],width)))
        elif KEY in msg[j+2:k]:
            skipped["attribute_only"]+=1
    return events,dict(skipped)


def first(events):
    # This operation is retrospective. Keep all ties visible.
    groups = defaultdict(list)
    for t,k,p in events:
        groups[k].append((t,p))
    result = {}
    for k,window in groups.items():
        t = min(a for a,_ in window)
        paths = {p for a,p in window if a==t}
        result[k] = next(iter(paths)) if len(paths)==1 else None
    return result


def compare(model, left, right, site=None):
    outputs = []
    picked = []
    for rows in (left,right):
        stream = [r for r in rows if site is None or site==r[1][0]]
        current = first(stream)
        by_second = defaultdict(list)
        earliest = {}
        for stamp,k,_ in stream:
            earliest[k] = min(stamp,earliest.get(k,stamp))
        for k,v in current.items():
            by_second[earliest[k]].append((repr(k),v))
        seen = {}
        for stamp,rows in sorted(by_second.items()):
            seen.update(model.evaluate(stamp,rows))
        picked.append(current)
        outputs.append({k:seen[repr(k)] for k in current})
    shared = picked[0].keys() & picked[1].keys()
    pair = dict(both=len(shared),union=len(picked[0].keys() | picked[1].keys()),
                same_origin=sum(bool(picked[0][k] and picked[1][k]) and
                    picked[0][k][-1]==picked[1][k][-1] for k in shared))
    for label in ("endpoint","edge"):
        counts = [Counter(getattr(r,label) for r in q.values()) for q in outputs]
        pair[label] = [[n[k] for k in LABELS] for n in counts]
        pair[label+"_separated"] = sum(getattr(outputs[0][k],label)=="new" and
                                       getattr(outputs[1][k],label)=="same" for k in shared)
    return pair


def run():
    model, hist = historical()
    windows = []
    archive = {}
    for pair in FILES:
        all_events = []
        for site in SITES:
            for tag in pair:
                url = f"https://data.ris.ripe.net/rrc{site}/2022.08/updates.20220817.{tag}.gz"
                raw = fetch(url, 20_000_000)
                events, extra = announcements(raw,site,tag)
                all_events.extend(events)
                archive[site+"/"+tag] = dict(sha=sha256(raw).hexdigest(),n=len(events),extra=extra)
        windows.append(all_events)
    return dict(archive=archive,history=hist, order=LABELS, all=compare(model,*windows),
                per_site={s:compare(model,*windows,s) for s in SITES})


if __name__=="__main__":
    path = HERE/"celer381.json"
    flag, = sys.argv[1:]
    check(flag in ("--capture","--verify") and (flag=="--verify" or not path.exists()),"mode")
    report = run()
    if flag=="--capture":
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(report,f,sort_keys=True,indent=2)
            f.write("\n")
    else:
        check(digest(report)==digest(json.loads(path.read_bytes())),"mismatch")
    print(report["all"])
