"""Additional measured routine calls; only post-lookup waits differ from 308."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import routine308 as a

PAUSES = (3,4,5,6,8,10)


def plan():
    for src in a.jobs():
        pair = src["pair"]
        j = 2*pair + src["rank"]
        idx = j%6 if pair<12 else j%2 if pair<16 else 2+j%4
        yield dict(src, delay_ms=PAUSES[idx])


def stamps():
    return {f:a.sha256((HERE/f).read_bytes()).hexdigest() for f in
            ("routine308.py","routine308.json","CONTROL308B.md","routine308b.py")}


def check(data):
    a.check(data["pins"]==stamps(), "artifact changes")
    a.check(json.loads((HERE/"routine308.json").read_bytes())["pins"]==a.pins(), "original")
    a.check(data["jobs_sha256"]==a.sha256(a.pack(list(plan()))).hexdigest(),"schedule")
    counts, gaps, ages = Counter(), [], Counter()
    for job, row in zip(plan(),data["rows"],strict=True):
        a.check(all(row[k]==v for k,v in job.items()),"plan")
        evidence = [a.sha256(v).hexdigest() for v in (a.ADDRESS,a.reference(job["pair"]))]
        a.check(row["content_sha256"]==[evidence,evidence],"digests")
        a.check(len(row["calls"])==4, "number of calls")
        for slot in (0,1):
            x,y=[c for c in row["calls"] if c["slot"]==slot]
            a.check([x["service"],y["service"]]==[0,1] and x["object"]==y["object"]==0, "route")
            a.check([x["method"],y["method"]]==[0,job["methods"][slot]],"method")
            a.check(x["switch"] is False and y["switch"] is True, "mark")
            a.check(x["status"]==y["status"]==200, "status")
            a.check(job["offsets_ms"][slot]*a.MS<=x["start"]<x["finish"]<y["start"]<y["finish"],"times")
            gap = y["start"]-x["finish"]
            a.check(gap>=job["delay_ms"]*a.MS,"observed delay")
            if y["method"]==0:
                counts[job["delay_ms"]] += 1
                gaps.append(gap)
                ages[(y["start"]-x["start"])//a.MS] += 1
    a.check(counts==Counter({p:16 for p in PAUSES}),"GET counts")
    print("seconds",data["elapsed_ns"]/1e9,"gaps ns",min(gaps),max(gaps),"ages ms",ages)


if __name__=="__main__":
    path = HERE/"routine308b.json"
    if sys.argv[1:]==["--collect"]:
        a.check(not path.exists(),"already collected")
        begin=a.CLOCK()
        jobs=list(plan())
        data=dict(pins=stamps(),jobs_sha256=a.sha256(a.pack(jobs)).hexdigest(),
                  clock="perf_counter_ns",rows=[])
        with ThreadPoolExecutor(max_workers=2) as pool:
            for job in jobs:
                data["rows"].append(a.run(pool,job,a.reference(job["pair"])))
        data["elapsed_ns"]=a.CLOCK()-begin
        check(data)
        with path.open("xb") as f:
            f.write(a.pack(data)+b"\n")
    else:
        a.check(not sys.argv[1:],"arguments")
        check(json.loads(path.read_bytes()))
