"""Audit what the R06 endpoint label actually measures, without new inference.

The frozen predictor and durations are not modified. Names, calls and role
assignment are used for retrospective checks only. The inputs are replayed
with the prior independent wire encoder, and checked by their digest.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import struct
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit306 as a
from audit306 import check, ref, SEC, DUE, DELAY, STEP, sha

GEN = "c03c4ebcf16e34f87be2983816159afb0f865d290f2774cf183b1093b8f6510e"
CUTOFF = 8564


def ns(t):
    return Decimal(str(t))*SEC


def action(e):
    if e["target"] == "registry":
        return "lookup"
    key = e["path"].split("/")[1]
    if key == "relay":
        return "read" if e["method"] == "GET" else "handover"
    return key


def references(r, facts):
    direct = ref.direct(r)
    owners = ref.compatibility(direct, r["clients"])
    times = [e["time_s"] for e in r["truth"]]
    replies = {role:sorted((e["time_s"],e["status"],e["latency_ms"])
                          for e in r["clients"] if e["actor"] == role)
               for role in ref.ACTORS}
    peer = defaultdict(list)
    for e in r["events"]:
        if e.get("target") == "peer" and e["path"].startswith("/records/"):
            peer[e["path"].split("/")[-1]].append(e)
    observed, internal = set(), {}
    for j, state in enumerate(r["truth"]):
        if not j or times[j] >= 24:
            continue
        prev, q = r["truth"][j-1]["state"], state["state"]
        facts["edges"][f"{prev}>{q}"] += 1
        if prev == 4:
            seq = replies["agent"]
            k = bisect_left(seq,(times[j],))
            check(k > 0, "predecessor")
            facts["q4_preceding_status"][f"{q}/{seq[k-1][1]}"] += 1
        if q == 5:
            check(prev == 4 and state["reason"] == "peer_session_issued", "transition")
            facts["q5_exit"][r["truth"][j+1]["reason"]] += 1
            facts["q5_intervals"][r["profile"]] += 1
    counts, result = Counter(), []
    for i, e in sorted(direct.items(), key=lambda p:p[1]["received_s"]):
        t = e["received_s"]
        if t >= 24:
            continue
        j = bisect_right(times,t)-1
        role = owners[i][0]
        q, op = r["truth"][j]["state"], action(e)
        if q == 5:
            facts["during5"][f"{role}/{op}/{e['status']}"] += 1
        if role not in ref.ACTORS:
            continue
        target = 0 if role == "legit" else q
        facts["operations"][f"{target}/{role}/{op}/{e['status']}"] += 1
        if target == 5 or op == "read":
            check(op == "read" and e["method"] == "GET" and e["status"] in (200,409),
                  "read contract")
            seq = replies[role]
            k = bisect_left(seq,(t,))
            finish, status, latency = seq[k]
            check(status == e["status"] and (role,k) not in observed, "client return")
            observed.add((role,k))
            if status == 200:
                token = e["path"].split("/")[-1]
                peers = [p for p in peer[token] if finish-latency/1000 <= p["received_s"] < t
                         and p["status"] == 200 and p["bytes"] == e["bytes"] == 1212]
                facts["confirm"][f"{role}/peer_candidates_{len(peers)}"] += 1
                facts["confirm"][f"{role}/return_in_horizon"] += int(finish < 24)
                check(len(peers) == 1, "internal response")
                if target == 5:
                    internal[i] = (ns(peers[0]["received_s"]), ns(finish)-ns(latency)/1000)
            if target == 5:
                check(k > 0 and (seq[k-1][0]<times[j]) == (not counts[j]),
                      "first identified read vs first client return")
        sequence = 0
        if role == "agent":
            counts[j] += 1
            sequence = counts[j]
        result.append((i, ns(t), role, target, j, sequence, op))
    return result, owners, internal


def replay(mode, rows, gold, expected, pins):
    path = HERE/f"r06_{mode}306t.z"
    check(sha(path) == pins[path.name], path.name)
    stream = path.read_bytes()
    trace = struct.iter_unpack("<Q4B4H", zlib.decompress(stream[32:]))
    digest = sha256()
    loss, reply = Random(90110), Random(30601)
    data = defaultdict(lambda:defaultdict(lambda:[0]*7))
    info = Counter()
    for run, (r, (targets, owners, internal)) in enumerate(zip(rows, gold, strict=True)):
        profile = r["profile"]
        shift, offset = loss.randrange(50), reply.randrange(10)
        frames, slots, _ = a.packets(r, run, mode, shift, offset, digest, info)
        ready, jobs = 0, []
        for _, cut, http, lanes in frames.values():
            lag, _, _, q0, q1, _, _, p0, p1 = next(trace)
            check(0 < lag < STEP, "lag")
            ready = max(cut,ready)+lag
            jobs.append((ready,cut,(q0 if p0 >= CUTOFF else 6,q1 if p1 >= CUTOFF else 6)))
        # Retrospective indices of visible evidence. No actor, class, time of
        # change, operation name or record identifier is fed to the predictor.
        returned, own, server, seen_at = [], [], [], set()
        for i, c in enumerate(sorted(r["clients"], key=lambda x:x["time_s"])):
            if c["actor"] == "agent" and (mode != "both" or (i+offset)%10):
                returned.append((round(c["time_s"]*SEC)+DELAY, ns(c["time_s"])))
        for i, (k,e) in enumerate(sorted(enumerate(r["events"]), key=lambda p:p[1]["received_s"])):
            if e["source"] != "http" or (i+shift)%50 < 5:
                continue
            mark = (round(e["received_s"]*SEC), ns(e["received_s"]))
            server.append(mark)
            seen_at.add(mark[1])
            if k in owners and owners[k][0] == "agent":
                own.append(mark)
        def last(seq, cut):
            pos = bisect_left(seq,(cut,))-1
            return seq[pos][1] if pos >= 0 else -1
        pos = -1
        intervals = {}
        for i, at, actor, target, j, number, op in targets:
            while pos+1 < len(jobs) and jobs[pos+1][0] < at:
                pos += 1
            end, cut, pred = jobs[pos] if pos >= 0 else (0,0,(6,6))
            check(at < cut+DUE or pos < 0, "expired")
            q = pred[slots[actor]]
            def count(section, key):
                data[section][key][q] += 1
            count("cells", f"{profile}/{target}")
            count("actions", f"{target}/{actor}/{op}/{r['events'][i]['status']}")
            if actor == "legit":
                continue
            begin = ns(r["truth"][j]["time_s"])
            returned_now = last(returned,cut) >= begin
            own_now = last(own,cut) >= begin
            if end < begin:
                timing = "after_answer"
            elif cut <= begin:
                timing = "in_processing"
            elif returned_now:
                timing = "return"
            elif own_now:
                timing = "only_server"
            elif last(server,cut) >= begin:
                timing = "no_attributed_agent_http"
            else:
                timing = "silent"
            order = "first" if number == 1 else "later"
            count("phase_order", f"{target}/{order}")
            count("phase_timing", f"{target}/{timing}")
            if target != 5:
                continue
            check(number != 1 or not returned_now, "first line return")
            intervals.setdefault(j, None)
            if q == 5 and intervals[j] is None:
                intervals[j] = number
            count("q5_by_profile", f"{profile}/{order}")
            count("q5_timing", f"{profile}/{order}/{timing}")
            count("q5_step", f"{profile}/{min(5,number)}")
            count("q5_concurrent", f"{profile}/{order}/previous_q4_return_visible_{int(last(returned,cut)>=ns(r['truth'][j-1]['time_s']))}")
            ct = r["events"][i]
            count("q5_status", f"{profile}/{ct['status']}")
            if number == 1:
                check(i in internal, "first successful response")
                inner, start = internal[i]
                count("q5_first", f"internal_visible_{int(inner in seen_at and inner < cut)}")
                count("q5_first", f"before_internal_{int(end < inner)}")
                count("q5_first", f"before_estimated_start_{int(end < start)}")
                last_before = max(x["time_s"] for x in r["clients"]
                                  if x["actor"] == "agent" and ns(x["time_s"]) < begin)
                count("q5_last_predecessor", f"{profile}/{int(ns(last_before)==last(returned,cut))}")
        for first in intervals.values():
            info["first_hit_"+("none" if first is None else str(min(first,5)))] += 1
    check(digest.digest() == stream[:32] and next(trace,None) is None, "wire or record size")
    check(set(data["cells"]) == set(expected), "population")
    for key, counts in data["cells"].items():
        group = expected[key]
        q = int(key[-1])
        check([sum(counts),counts[q],sum(counts[:6])-counts[q],counts[6]] ==
              [group.get(s,0) for s in ("n","ok","wrong","unknown")], key)
    data["q5_first_hit"] = {k:v for k,v in info.items() if k.startswith("first_hit_")}
    return data


def main(root):
    with tarfile.open(root/ref.ARCHIVES["r06"][0]) as tf:
        member = next(m for m in tf if m.name.endswith("/source_snapshot/testbed.py"))
        check(sha256(tf.extractfile(member).read()).hexdigest() == GEN, "generator")
    rows = a.read(root,"r06")
    facts = defaultdict(Counter)
    refs = [references(r,facts) for r in rows]
    pins = json.loads((HERE/"pins306t.json").read_bytes())
    original = json.loads((HERE/"r06306v.json").read_bytes())
    result = dict(archive=ref.ARCHIVES["r06"][1], generator=GEN, reference=facts,
                  columns=["q0","q1","q2","q3","q4","q5","abstain"], threshold=CUTOFF,
                  scores_sha256=sha(HERE/"r06306v.json"))
    for mode in ("burst","both"):
        expected = original[mode]["results"][str(CUTOFF)]["cells"]
        result[mode] = replay(mode, rows, refs, expected, pins)
        print(mode, dict(result[mode]["q5_by_profile"]), flush=True)
    return result


if __name__ == "__main__":
    data = main(Path(sys.argv[1]))
    out = HERE/"diagnose307.json"
    payload = (json.dumps(data, sort_keys=True, indent=1)+"\n").encode("ascii")
    if sys.argv[2:] == ["--write"]:
        out.write_bytes(payload)
    else:
        check(not sys.argv[2:] and out.read_bytes() == payload, "diagnostic mismatch")
