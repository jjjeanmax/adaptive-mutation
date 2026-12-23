"""Recompute the original observations from captured effects. No tasks are run."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random

HERE = Path(__file__).resolve().parent
ALL = ["q"+str(n) for n in range(6)]
LIMIT = 250_000_000
MS = 1_000_000


def check(ok):
    if not ok:
        raise ValueError("archive invariant failed")


def read(name, pin):
    raw = (HERE / name).read_bytes().replace(b"\r\n",b"\n")
    check(sha256(raw).hexdigest()==pin)
    return raw


def verify_entry(item, case, index):
    mode, repeat, interval, when, change = case
    focus = repeat%2
    tick = item["begin"]
    last_issue = item["packets"][1]["packet"]["issued"]
    use, receipt = item["use"],item["receipt"]
    checked, finish = item["checked"], item["finish"]
    logs = item["effects"]
    check(item["index"]==index and tick < last_issue <= receipt[0]["read"]
          <= receipt[1]["read"] <= checked <= use[0]["read"] <= use[1]["read"] <= finish)
    check(len(item["inputs"])==len(item["packets"])==len(use)==len(receipt)==2)
    product = ["match","item"] if mode=="lookup" else ["copy","data"]
    pair = ["q0","q3" if mode=="lookup" else "q5"]
    # Reconstruct the end of the original task from the journal, before
    # looking at either slot readings or the scored decisions.
    actual = []
    for side in range(2):
        effect = logs[str(side)]
        start, commit, returned = (effect[k] for k in ("start","commit","returned"))
        check(tick <= start < last_issue <= effect["result"][2] <= commit <= returned)
        check(effect["result"][:2]==product)
        if returned <= receipt[0]["read"]:
            outcome = "early"
        elif checked <= effect["result"][2] <= returned <= use[0]["read"]:
            outcome = "late"
        elif finish <= effect["result"][2]:
            outcome = "live"
        else:
            raise ValueError("uncertain worker timing")
        actual.append(outcome)
    check(actual[focus]==when and actual[1-focus]=="live")
    # Verify both committed tasks existed before the first packet was issued.
    check(max(logs[str(i)]["start"] for i in (0,1)) < item["packets"][0]["packet"]["issued"])
    key = logs[str(focus)]["key"]
    replacing = when!="live" and change in ("next","lag","same")
    check(set(logs)==({"0","1","2"} if replacing else {"0","1"}))
    updates = item["updates"]
    expected = []
    if replacing:
        repl = logs["2"]
        check(logs[str(focus)]["returned"] <= repl["start"]
              <= (receipt if when=="early" else use)[0]["read"])
        check(finish <= repl["result"][2] <= repl["commit"] <= repl["returned"])
        check(repl["key"]==key[:-1]+[1 if change=="same" else 2] and repl["result"][:2]==product)
        expected = [repl["key"]]
    elif when!="live" and change in ("clear","gap"):
        expected = [None if change=="clear" else "gap"]
    check([v for t,v in updates]==expected)
    for stamp,_ in updates:
        check(logs[str(focus)]["returned"] <= stamp)
        if change=="lag":
            check(finish<=stamp<=logs["2"]["result"][2])
        else:
            check(stamp<=(receipt if when=="early" else use)[0]["read"])
    for side in (0,1):
        token = str(side)
        k = ["session"+str(index),"boot","job"+token,"call"+token,1,"slot"+token,1]
        effect = logs[token]
        check(effect["key"]==k)
        observation = item["inputs"][side]
        check(observation == dict(key=k, order=[], use=[], seen=observation["seen"],
               work=dict(page=["item","data"], arg=product[1], product=product,
                         field="content", source="inside", channel=None)))
        msg = item["packets"][side]
        packet = msg["packet"]
        raw = json.dumps(packet,sort_keys=True,separators=(",",":")).encode()
        check(sha256(raw).hexdigest()==msg["pin"])
        check(packet["key"]==k and packet["limit"]==LIMIT and packet["begin"]==tick)
        answer = packet["answer"]
        check(effect["start"]<=observation["seen"]<answer["tick"]<=packet["issued"]<=last_issue)
        check(answer==dict(tick=answer["tick"], phases=pair, operation_only=pair, order_only=ALL,
                           reason="missing_or_conflicting_link",automatic_defender_action_authorized=False))
        original = None if side==focus and change=="missing" else (
                   str(1-side) if side==focus and change=="foreign" else token)
        for stage in (receipt,use):
            r = stage[side]
            t = r["read"]
            check(r["received"]==receipt[side]["read"])
            visible = k
            for stamp,value in updates:
                if side==focus and stamp<=t:
                    visible=value
            check(r["record"]==visible)
            fresh = t<tick+LIMIT
            for name, binding in (("process",k),("current",visible)):
                valid = binding==k
                reason = "not_current" if not valid else ("same_call" if fresh else "expired")
                check(r[name]==dict(phases=pair if fresh and valid else ALL,reason=reason,
                                    automatic_defender_action_authorized=False))
            replacement = replacing and side==focus and logs["2"]["start"]<=t
            slot = "2" if replacement else token
            completed = None if original is None else logs[original]["returned"]<=t
            identity = original==slot
            valid = identity and not completed
            check(r["slot"]==slot and r["token"]==original and r["done"] is completed)
            check(r["same"] is identity and r["valid"] is valid)
            check(r["local"]==(pair if valid and visible==k and fresh else ALL))
    return actual


def summary():
    protocol = json.loads(read("protocol.json","e3160ec7ee060302f87ffdcb1c19faedc65f183392ee85e8b3b3cde3652c05b5"))
    raw = read("records.jsonl", "2aa41a346a4a279745a1e6e14c98be0a49c508a715761ee261e9a9f7aab7eeac")
    for f in ("PLAN.md","run.py"):
        read(f, protocol["sha256_lf"][f])
    cases = list(map(list,product(("lookup","copy"), range(6), (4,8), ("live","early","late"),
                                  ("clear","lost","gap","next","lag","same","missing","foreign"))))
    random.Random(7001).shuffle(cases)
    check(cases==protocol["cases"] and len(raw.splitlines())==len(cases)==576)
    cells = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    last_end = 0
    for i, line in enumerate(raw.splitlines()):
        row = json.loads(line)
        check(row["begin"]>last_end)
        case = cases[i]
        operation, repeat, interval, when, change = case
        actual = verify_entry(row,case,i)
        last_end = max(effect["returned"] for effect in row["effects"].values())
        focus = repeat%2
        due = row["finish"] - row["begin"] < LIMIT
        origin = row["packets"][1]["packet"]["issued"]
        for side in (0,1):
            stage = row["use"][side]
            receipt = row["receipt"][side]
            m = dict(n=1, due=due, process=due and len(stage["process"]["phases"])==2,
                     receipt=due and len(receipt["current"]["phases"])==2,
                     current=due and len(stage["current"]["phases"])==2,
                     local=due and len(stage["local"])==2)
            if side!=focus:
                cells["sibling"].update(m)
                continue
            group = "alive" if actual[side]=="live" else "ended"
            for name in (group, when, group+"_"+change, group+"_"+operation,
                         when+"_"+change,group+"_"+str(interval)):
                cells[name].update(m)
            label = str(interval)
            for name, stamp in (("receipt",receipt["read"]),("use",stage["read"]),("finish",row["finish"])):
                times[label+"_"+name][when].append(stamp-origin)
    latencies = {}
    for key, groups in times.items():
        low = max(min(v) for v in groups.values())
        high = min(max(v) for v in groups.values())
        report = {"overlap_ns":[low,high] if low<=high else []}
        for name, values in groups.items():
            seq=sorted(values)
            report[name]=dict(n=len(seq),min_ns=seq[0],max_ns=seq[-1],
                 p50_ns=seq[(len(seq)*50-1)//100], p95_ns=seq[(len(seq)*95-1)//100],
                 in_overlap=sum(low<=v<=high for v in seq))
        latencies[key] = report
    return dict(cells=dict(cells),delays=latencies)


if __name__=="__main__":
    result=summary()
    path = HERE/"result.json"
    if not path.exists():
        with path.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write("\n")
    check(result==json.loads(path.read_bytes()))
    for name in ("live","early","late","ended","sibling"):
        print(name, dict(result["cells"][name]))
    for name, d in sorted(result["delays"].items()):
        print(name,d["overlap_ns"],[(k,d[k]["in_overlap"],d[k]["p50_ns"]) for k in ("live","early","late")])
