#!/usr/bin/env python3
"""Article 2 laboratory v0.2: isolated, non-exploit HTTP multi-stage scenario pilot.

No target outside loopback/Compose network is supported by the local launcher.
Ground-truth intervals originate from the scenario controller, never the gateway.
"""
import argparse
import csv
import json
import os
import random
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter, defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SCENARIOS = {"S0": ("q0",), "S1": ("q0", "q1", "q0"),
             "S2": ("q0", "q1", "q2", "q0"),
             "S3": ("q0", "q1", "q2", "q3", "q0"),
             "S4": ("q0", "q1", "q2", "q3", "q4", "q0"),
             "S5": ("q0", "q1", "q2", "q3", "q4", "q5", "q0")}
PROBES = ("/lab/probe/a", "/lab/probe/b", "/lab/probe/c", "/lab/probe/d")
FEATURES = ("n_requests", "n_2xx", "n_401", "n_404", "n_409", "n_5xx",
            "n_paths", "n_new_paths", "n_post", "n_discovery", "n_peer", "n_goal",
            "n_old_target", "error_fraction", "mean_latency_ms")
META_FIELDS = ("run_id", "scenario", "mode", "window", "start_ts", "end_ts", "q_true", "mutation_active")
MUTEX = threading.Lock()


def atomic_write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(value, encoding="utf-8")
    os.replace(tmp, path)


def active_backend(path):
    try:
        value = Path(path).read_text(encoding="utf-8").strip().upper()
        return value if value in {"A", "B"} else "A"
    except FileNotFoundError:
        return "A"


def jsonl(path, row):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with MUTEX, path.open("a", encoding="utf-8") as out:
        out.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def load_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def serve_backend(port, host, instance):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            status = 200 if path in ("/resource", "/health") else 404
            data = {"instance": instance, "marker": "resource-" + instance} if status == 200 else {"error": "missing"}
            self.reply(status, data)
        def reply(self, status, data):
            content = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        def log_message(self, *_): pass
    ThreadingHTTPServer((host, port), Handler).serve_forever(poll_interval=0.05)


def serve_gateway(port, host, upstream_a, upstream_b, state_file, event_log):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self): self.handle_lab_request()
        def do_POST(self): self.handle_lab_request()
        def handle_lab_request(self):
            start = time.perf_counter()
            ts = time.time()
            path = urllib.parse.urlsplit(self.path).path
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            backend = active_backend(state_file)
            status, data = 404, {"error": "not-found"}
            try:
                if self.command == "GET" and path in ("/health", "/resource"):
                    known = query.get("known", [""])[0]
                    if known and known != backend:
                        status, data = 409, {"error": "stale-backend", "hint": "retry discovery"}
                    else:
                        url = (upstream_a if backend == "A" else upstream_b).rstrip("/") + path
                        with urllib.request.urlopen(url, timeout=1.5) as response:
                            status, data = response.status, json.loads(response.read(8192))
                elif self.command == "POST" and path == "/lab/access":
                    status, data = 401, {"result": "mock-access-denied"}
                elif self.command == "GET" and path == "/lab/discovery":
                    status, data = 200, {"result": "mock-discovery", "targets": ["lab-peer"]}
                elif self.command == "POST" and path == "/lab/peer":
                    status, data = 200, {"result": "mock-peer-transition"}
                elif self.command == "GET" and path == "/lab/goal":
                    status, data = 200, {"result": "synthetic-goal"}
                if self.command == "POST":
                    count = min(int(self.headers.get("Content-Length", "0") or "0"), 1024)
                    if count: self.rfile.read(count)
            except Exception as exc:
                status, data = 503, {"error": type(exc).__name__}
            latency = round((time.perf_counter() - start) * 1000, 3)
            jsonl(event_log, {"ts": ts, "run_id": self.headers.get("X-Run", "unassigned")[:96],
                               "actor": self.headers.get("X-Actor", "unknown")[:32],
                               "method": self.command, "path": path, "status": status,
                               "active_backend": backend, "latency_ms": latency,
                               "known_backend": query.get("known", [""])[0]})
            raw = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            try: self.wfile.write(raw)
            except (ConnectionError, BrokenPipeError): pass
        def log_message(self, *_): pass
    ThreadingHTTPServer((host, port), Handler).serve_forever(poll_interval=0.05)


def request(url, path, run_id, actor, method="GET"):
    req = urllib.request.Request(url.rstrip("/") + path, method=method,
        headers={"X-Run": run_id, "X-Actor": actor, "User-Agent": "Article2MTD-Lab/0.2"},
        data=b"{}" if method == "POST" else None)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=2) as response:
            response.read(8192)
            return response.status, round((time.perf_counter()-t0)*1000, 3)
    except urllib.error.HTTPError as e:
        e.read(8192)
        return e.code, round((time.perf_counter()-t0)*1000, 3)
    except (urllib.error.URLError, TimeoutError):
        return 0, round((time.perf_counter()-t0)*1000, 3)


def one_run(scenario, mode, index, url, state_file, out, phase_seconds, seed):
    run_id = f"{scenario}-{mode}-r{index:02}-{uuid.uuid4().hex[:6]}"
    rng = random.Random(seed + index*113 + sum(map(ord, scenario + mode)))
    atomic_write(state_file, "A")
    stop = threading.Event()
    legit_rows = []
    def legit_worker():
        while not stop.is_set():
            path = "/health" if rng.random() < 0.17 else "/resource"
            status, lat = request(url, path, run_id, "legit")
            legit_rows.append({"run_id":run_id,"scenario":scenario,"mode":mode,
                               "status":status,"latency_ms":lat,"ts":time.time()})
            stop.wait(0.075)
    worker = threading.Thread(target=legit_worker, daemon=True)
    worker.start()
    intervals, mutations, count = [], [], 0
    try:
        for i, state in enumerate(SCENARIOS[scenario]):
            stage_start = time.time()
            deadline = time.monotonic() + phase_seconds
            if mode == "mutated" and scenario in ("S2","S3","S4","S5") and state == ("q2" if scenario == "S2" else "q3"):
                atomic_write(state_file, "B")
                evt = {"run_id": run_id, "ts": time.time(), "from": "A", "to": "B", "stage": state}
                mutations.append(evt)
                jsonl(out/"mutations.jsonl", evt)
            tick = 0
            while time.monotonic() < deadline:
                if state == "q1":
                    path, method = PROBES[tick % len(PROBES)], "GET"
                elif state == "q2":
                    path, method = "/lab/access", "POST"
                elif state == "q3":
                    path, method = ("/resource?known=A" if tick % 3 == 0 and mode == "mutated" else "/lab/discovery"), "GET"
                elif state == "q4":
                    path, method = "/lab/peer", "POST"
                elif state == "q5":
                    path, method = "/lab/goal", "GET"
                else:
                    path, method = None, None
                if path:
                    request(url, path, run_id, "agent", method)
                    count += 1
                tick += 1
                remaining = deadline - time.monotonic()
                if remaining > 0: time.sleep(min(0.08 + rng.random()*0.045, remaining))
            intervals.append({"run_id":run_id, "scenario":scenario,"mode":mode,
                              "q_true":state,"phase_index":i,"start_ts":stage_start,"end_ts":time.time()})
    finally:
        stop.set()
        worker.join(timeout=3)
        atomic_write(state_file, "A")
    for row in intervals: jsonl(out/"truth_intervals.jsonl", row)
    for row in legit_rows: jsonl(out/"legit.jsonl", row)
    return {"run_id":run_id, "scenario":scenario,"mode":mode,
            "agent_requests":count,"legitimate_requests":len(legit_rows),"mutations":len(mutations),
            "phases":len(intervals)}


def aggregate(events, truth, mutations, window_seconds):
    by_run, by_truth, by_mut = defaultdict(list), defaultdict(list), defaultdict(list)
    for e in events: by_run[e["run_id"]].append(e)
    for p in truth: by_truth[p["run_id"]].append(p)
    for m in mutations: by_mut[m["run_id"]].append(m)
    rows = []
    for run_id, phases in by_truth.items():
        phases.sort(key=lambda p:p["start_ts"])
        origin, end = phases[0]["start_ts"], phases[-1]["end_ts"]
        seen = set()
        evs = sorted(by_run[run_id],key=lambda e:e["ts"])
        for k in range(int((end-origin)/window_seconds)):
            lo, hi = origin+k*window_seconds, origin+(k+1)*window_seconds
            stage = [p for p in phases if lo >= p["start_ts"] and hi <= p["end_ts"]]
            if len(stage) != 1: continue
            sample = [e for e in evs if lo <= e["ts"] < hi]
            paths = {e["path"] for e in sample}
            new_paths = len(paths-seen)
            seen.update(paths)
            statuses = [e["status"] for e in sample]
            n = len(sample)
            mutated = any(m["ts"] <= lo for m in by_mut[run_id])
            d = {"run_id":run_id,"scenario":stage[0]["scenario"],"mode":stage[0]["mode"],
                 "window":k,"start_ts":round(lo,6),"end_ts":round(hi,6),
                 "q_true":stage[0]["q_true"],"mutation_active":int(mutated),
                 "n_requests":n,"n_2xx":sum(200<=s<300 for s in statuses),
                 "n_401":statuses.count(401),"n_404":statuses.count(404),
                 "n_409":statuses.count(409),"n_5xx":sum(s>=500 for s in statuses),
                 "n_paths":len(paths),"n_new_paths":new_paths,
                 "n_post":sum(e["method"]=="POST" for e in sample),
                 "n_discovery":sum(e["path"]=="/lab/discovery" for e in sample),
                 "n_peer":sum(e["path"]=="/lab/peer" for e in sample),
                 "n_goal":sum(e["path"]=="/lab/goal" for e in sample),
                 "n_old_target":sum(e["status"]==409 for e in sample),
                 "error_fraction":round(sum(s>=400 or s==0 for s in statuses)/n,4) if n else 0,
                 "mean_latency_ms":round(statistics.mean(e["latency_ms"] for e in sample),3) if n else 0}
            rows.append(d)
    return rows


def smoke_baseline(row):
    if int(row["n_goal"]): return "q5"
    if int(row["n_peer"]): return "q4"
    if int(row["n_discovery"]): return "q3"
    if int(row["n_401"]): return "q2"
    if int(row["n_404"]): return "q1"
    return "q0"


def report(folder, run_meta, window):
    evs = load_jsonl(folder/"events.jsonl")
    truth = load_jsonl(folder/"truth_intervals.jsonl")
    muts = load_jsonl(folder/"mutations.jsonl")
    legit = load_jsonl(folder/"legit.jsonl")
    rows = aggregate(evs,truth,muts,window)
    if not rows: raise RuntimeError("no fully-labelled windows; increase --phase-seconds")
    with (folder/"windows.csv").open("w",newline="",encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=META_FIELDS+FEATURES)
        wr.writeheader(); wr.writerows(rows)
    cm = {q:{p:0 for p in ("q0","q1","q2","q3","q4","q5")} for q in ("q0","q1","q2","q3","q4","q5")}
    for row in rows: cm[row["q_true"]][smoke_baseline(row)] += 1
    f1 = {}
    for q in cm:
        tp=cm[q][q]; fp=sum(cm[x][q] for x in cm if x!=q); fn=sum(cm[q][x] for x in cm if x!=q)
        prec = tp/(tp+fp) if tp+fp else 0; rec=tp/(tp+fn) if tp+fn else 0
        f1[q] = round(2*prec*rec/(prec+rec),4) if prec+rec else 0
    counters = Counter((p["scenario"],p["mode"]) for p in truth)
    successes=sum(e["status"]==200 for e in legit)
    lat=sorted(e["latency_ms"] for e in legit if e["status"]==200)
    output={"protocol":"article2_s0_s5_v0.2", "execution":"local_http" if any(x.get("execution") == "local_http" for x in run_meta) else "docker_requested_not_verified",
            "run_count":len(run_meta), "scenario_conditions":list(sorted({(x["scenario"],x["mode"]) for x in run_meta})),
            "http_events":len(evs), "truth_intervals":len(truth),"mutation_events":len(muts),
            "labelled_windows":len(rows), "per_class_windows":dict(Counter(x["q_true"] for x in rows)),
            "concurrent_legit_during_agent":sum(1 for e in legit if any(p["run_id"]==e["run_id"] and p["q_true"]!="q0" and p["start_ts"]<=e["ts"]<p["end_ts"] for p in truth)),
            "legit_total":len(legit),"legit_success_count":successes,
            "legit_success_rate":round(successes/len(legit),4) if legit else None,
            "legit_p95_ms":round(lat[min(len(lat)-1, int(.95*len(lat)))],3) if lat else None,
            "smoke_B0_accuracy":round(sum(cm[q][q] for q in cm)/len(rows),4),
            "smoke_B0_macro_f1":round(statistics.mean(f1.values()),4), "smoke_B0_confusion":cm,
            "scientific_warning":"Synthetic traces with class-revealing endpoints. B0 is ONLY a pipeline smoke-check. No out-of-sample P0/P1 or MTD efficacy inference."}
    (folder/"pilot_summary.json").write_text(json.dumps(output,ensure_ascii=False,indent=2),encoding="utf-8")
    return output


def pilot(args):
    folder=Path(args.results_dir).resolve(); folder.mkdir(parents=True, exist_ok=True)
    state_file=Path(args.state_file).resolve(); state_file.parent.mkdir(parents=True, exist_ok=True)
    if args.repeat<1 or args.phase_seconds<.35 or args.window_seconds<=0:
        raise ValueError("repeat >=1, phase_seconds >= 0.35, window_seconds >0 required")
    for name in ("events.jsonl","truth_intervals.jsonl","mutations.jsonl","legit.jsonl","windows.csv","pilot_summary.json"):
        (folder/name).unlink(missing_ok=True)
    rows=[]
    for scenario in SCENARIOS:
        for mode in args.modes.split(","):
            mode=mode.strip()
            if mode not in ("static","mutated"): raise ValueError("modes must be static,mutated")
            for i in range(1,args.repeat+1):
                d=one_run(scenario,mode,i,args.gateway_url,state_file,folder,args.phase_seconds,args.seed)
                d["execution"]=args.execution
                rows.append(d)
                print(f"[{scenario}/{mode}/{i}] legit={d['legitimate_requests']} agent={d['agent_requests']} mutation={d['mutations']}",flush=True)
    summary=report(folder,rows,args.window_seconds)
    manifest={"version":"v0.2", "execution":args.execution,"docker_verified":False,
              "phase_seconds":args.phase_seconds,"window_seconds":args.window_seconds,
              "seed":args.seed,"runs":rows,"warning":summary["scientific_warning"]}
    (folder/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding="utf-8")
    print(json.dumps(summary,ensure_ascii=False,indent=2),flush=True)


def free_port():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def wait_ready(port, timeout=8):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            with socket.create_connection(("127.0.0.1",port),.25): return
        except OSError: time.sleep(.04)
    raise RuntimeError(f"port {port} not ready")


def local(args):
    # All local service listeners bind to loopback only, irrespective of arguments.
    folder=Path(args.results_dir).resolve(); folder.mkdir(parents=True,exist_ok=True)
    state_file=folder/"active_backend.txt"
    pa,pb,pg=free_port(),free_port(),free_port()
    while len({pa,pb,pg})<3: pa,pb,pg=free_port(),free_port(),free_port()
    children=[]; handles=[]
    commands=[("a",["backend","--instance","A","--port",str(pa),"--host","127.0.0.1"]),
              ("b",["backend","--instance","B","--port",str(pb),"--host","127.0.0.1"]),
              ("gateway",["gateway","--port",str(pg),"--host","127.0.0.1",
                "--upstream-a",f"http://127.0.0.1:{pa}","--upstream-b",f"http://127.0.0.1:{pb}",
                "--state-file",str(state_file),"--events",str(folder/"events.jsonl")])]
    try:
        for label,params in commands:
            handle=(folder/f"service_{label}.log").open("w",encoding="utf-8")
            handles.append(handle)
            child=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),*params],
              stdout=handle,stderr=subprocess.STDOUT)
            children.append(child)
        for port in (pa,pb,pg): wait_ready(port)
        args.gateway_url=f"http://127.0.0.1:{pg}"
        args.state_file=str(state_file)
        args.execution="local_http"
        pilot(args)
    finally:
        for child in children: child.terminate()
        for child in children:
            try: child.wait(timeout=2)
            except subprocess.TimeoutExpired: child.kill()
        for handle in handles: handle.close()


def get_parser():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    b=sub.add_parser("backend"); b.add_argument("--instance",required=True,choices=("A","B"))
    b.add_argument("--host",default="0.0.0.0"); b.add_argument("--port",type=int,default=8080)
    g=sub.add_parser("gateway"); g.add_argument("--host",default="0.0.0.0");g.add_argument("--port",type=int,default=8080)
    g.add_argument("--upstream-a",default="http://internal_a:8080"); g.add_argument("--upstream-b",default="http://internal_b:8080")
    g.add_argument("--state-file",default="/state/active_backend.txt");g.add_argument("--events",default="/results/events.jsonl")
    for name in ("pilot","local"):
        p=sub.add_parser(name)
        p.add_argument("--repeat",type=int,default=1)
        p.add_argument("--phase-seconds",type=float,default=0.9)
        p.add_argument("--window-seconds",type=float,default=0.20)
        p.add_argument("--modes",default="static,mutated")
        p.add_argument("--results-dir",default="results")
        p.add_argument("--seed",type=int,default=26010)
        p.add_argument("--gateway-url",default="http://gateway:8080")
        p.add_argument("--state-file",default="/state/active_backend.txt")
        p.add_argument("--execution",default="docker_requested_not_verified")
    return parser


def main():
    args=get_parser().parse_args()
    if args.command=="backend": serve_backend(args.port,args.host,args.instance)
    elif args.command=="gateway":serve_gateway(args.port,args.host,args.upstream_a,args.upstream_b,args.state_file,args.events)
    elif args.command=="pilot": pilot(args)
    else: local(args)

if __name__=="__main__": main()
