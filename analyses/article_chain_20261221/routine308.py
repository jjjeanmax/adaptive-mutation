"""Paired local-only q0 controls, without classifier or network connections."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
MS = 1_000_000
ALIAS = "records"
COUNT = 4096
ADDRESS = b"1"
CLOCK = time.perf_counter_ns


def check(ok, message):
    if not ok:
        raise ValueError(message)


def pack(data):
    return json.dumps(data, sort_keys=True, separators=(",",":")).encode("ascii")


def pins():
    return {f:sha256((HERE/f).read_bytes()).hexdigest() for f in ("CONTROL308.md","routine308.py")}


def jobs():
    for pair in range(32):
        # Four crossed binary factors. Rotate the 8 pause levels through the blocks.
        mode = pair//16
        slot = (pair//2)%2
        lead = (pair//4)%2
        pause = 600 + 25*((pair%8 + 3*(pair//8))%10)
        methods = [0,0]
        methods[slot] = mode
        for rank in (0,1):
            wait = 20*((rank+pair)%2)
            yield dict(pair=pair, rank=rank, methods=methods, delay_ms=wait,
                       offsets_ms=[pause + 6*(s != lead) for s in (0,1)])


def sleep_until(deadline):
    while True:
        remain = deadline-CLOCK()
        if remain <= 0:
            return
        time.sleep(remain/1e9)


def local_read(files, service, key, selection):
    # Each invocation uses a fresh in-memory cursor. No shared file positions.
    with BytesIO(files[service][key]) as source:
        if selection is None:
            data = source.read()
        else:
            start, size = selection
            source.seek(start)
            data = source.read(size)
        return 200, data


def client(slot, job, files, barrier, origin):
    calls, payloads = [], []
    def request(service, key, method, selection=None):
        start = CLOCK()
        status, body = local_read(files,service,key,selection)
        end = CLOCK()
        calls.append(dict(slot=slot, method=method, service=service, object=0, switch=bool(calls),
                          start=start-epoch, finish=end-epoch, status=status))
        payloads.append(body)
        return body, end

    verb = job["methods"][slot]
    barrier.wait()
    epoch = origin[0]
    sleep_until(epoch + job["offsets_ms"][slot]*MS)
    address, done = request(0, ALIAS, 0)
    service = int(address)
    if job["delay_ms"]:
        sleep_until(done + job["delay_ms"]*MS)
    request(service, "report", verb, (0,COUNT) if verb else None)
    return calls, payloads


def run(pool, job, expected):
    origin = []
    barrier = threading.Barrier(2, action=lambda:origin.append(CLOCK()), timeout=5)
    files = {0:{ALIAS:bytes([49])}, 1:{"report":bytes(bytearray(expected))}}
    work = [pool.submit(client,s,job,files,barrier,origin) for s in (0,1)]
    calls, evidence = [], []
    for task in work:
        pair, values = task.result()
        check(values == [ADDRESS,expected], "content")
        check(pair[1]["service"] == int(values[0]), "returned service")
        calls.extend(pair)
        evidence.append([sha256(v).hexdigest() for v in values])
    return dict(job, calls=sorted(calls,key=lambda x:x["start"]), content_sha256=evidence)


def reference(pair):
    return bytes((x*13+pair*31+x//29)%256 for x in range(COUNT))


def verify(data):
    check(data["pins"] == pins(), "program or plan")
    expected = list(jobs())
    check(data["jobs_sha256"] == sha256(pack(expected)).hexdigest(), "plan")
    check(len(data["rows"]) == len(expected) == 64, "sessions")
    gaps = {0:[],20:[]}
    durations, starts = [], []
    for job, row in zip(expected,data["rows"],strict=True):
        check(all(row[k]==v for k,v in job.items()), "plan order")
        witness = [sha256(v).hexdigest() for v in (ADDRESS,reference(job["pair"]))]
        check(row["content_sha256"] == [witness,witness], "content digests")
        check(len(row["calls"]) == 4, "number of calls")
        for slot in (0,1):
            a,b = [x for x in row["calls"] if x["slot"] == slot]
            check([a["service"],b["service"]]==[0,1] and a["object"]==b["object"]==0, "identity")
            check([a["method"],b["method"]]==[0,job["methods"][slot]], "method")
            check(a["switch"] is False and b["switch"] is True, "switch")
            check(a["status"]==b["status"]==200, "status")
            check(all(type(x[t]) is int for x in (a,b) for t in ("start","finish")), "time type")
            check(a["start"]>=job["offsets_ms"][slot]*MS>=300*MS, "warmup")
            check(a["start"]<a["finish"]<=b["start"]<b["finish"], "ordering")
            gap = b["start"]-a["finish"]
            check(gap >= job["delay_ms"]*MS, "delay")
            gaps[job["delay_ms"]].append(gap)
            durations.extend((a["finish"]-a["start"],b["finish"]-b["start"]))
            starts.append(a["start"])
    check(len(durations)==256 and all(len(v)==64 for v in gaps.values()), "denominators")
    print("Elapsed seconds",data["elapsed_ns"]/1e9, "first starts ns",min(starts),max(starts))
    print("Response duration ns",min(durations),max(durations))
    for delay, values in gaps.items():
        print(delay, "ms condition, actual ns",min(values),max(values))


if __name__ == "__main__":
    path = HERE/"routine308.json"
    if sys.argv[1:] == ["--collect"]:
        check(not path.exists(), "existing recording")
        start = CLOCK()
        schedule = list(jobs())
        out = dict(pins=pins(),jobs_sha256=sha256(pack(schedule)).hexdigest(),
                   clock="perf_counter_ns", rows=[])
        with ThreadPoolExecutor(max_workers=2) as pool:
            for job in schedule:
                out["rows"].append(run(pool,job,reference(job["pair"])))
        out["elapsed_ns"] = CLOCK()-start
        verify(out)
        with path.open("xb") as f:
            f.write(pack(out)+b"\n")
    else:
        check(not sys.argv[1:],"arguments")
        verify(json.loads(path.read_bytes()))
