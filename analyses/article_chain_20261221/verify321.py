"""Independent zero-delay audit. Run python -I -B verify321.py ROOT.

Construct a fresh input feed directly from journal fields, replay issue before
close, and verify transfers along observed successor edges. No capture321 or
score321 imports. No record keys or event payloads are exported.
"""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
import reference_order146 as order
from score138 import reference, m
from capture281d import f
from phase_request_deferred_link import DeferredLink, Authorization, Receipt, Note, Change, Call
from phase_request_arrival import Result

PIN = "0d3e24bea278d485c61ab9a182493ea9c8a4421500e884900b7f467fa11db78e"
OLD = "def9ad5851c8e2c2a68854e0d4cfca567579c26fffbf80030f4b5af2ec6bc4bf"
BRANCHES = (("strict", "off"), ("tied", "off"), ("strict", "clock"), ("tied", "clock"),
            ("strict", "journal"), ("tied", "journal"), ("journal", "off"), ("journal", "journal"))
NAMES = ("U", "C", "P", "O0", "O")


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def read(name, pin):
    raw = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    check(sha256(raw).hexdigest() == pin, "source", name)
    return json.loads(raw)["results"]


def unpack(item, width):
    n, code, pin = item
    raw = zlib.decompress(b64decode(code, validate=True))
    check(len(raw) == n*width and sha256(raw).hexdigest() == pin, "column")
    return [tuple(raw[k:k+width]) for k in range(0, len(raw), width)]


def audit(rec, saved, old, setup, table, links):
    p = f.t.p
    models = [DeferredLink(setup, table, order=x, late=y) for x, y in BRANCHES]
    raw = unpack(saved["both"], 8)
    for col, variant in enumerate(("strict", "ties")):
        baseline = unpack(old[variant+"/both"]["unknown"], 3)
        check([r[col] for r in raw] == [r[1] for r in baseline], "baseline")

    # The full source journal is used only for its ordering within one log.
    # Gaps caused by deleted rows do not affect relative order.
    service, feed, issued, auth_pos = {}, [], {}, {}
    pending = defaultdict(list)
    for pos, event in enumerate(rec["events"]):
        if event["source"] == "auth" and event["session_binding_status"] == "actual_server_request_session":
            msg = Authorization(*p.support.identity(event), p.stamp(event), event["success"])
            feed.append((msg.stamp, msg, pos))
            if msg.ok and msg.before != msg.after:
                check(msg.after not in issued, "multiple grants")
                issued[msg.after] = msg
                auth_pos[msg.after] = pos
    receipts = {}
    for c in rec["clients"]:
        b = c["actual_response_binding"]
        t = p.ns(c["time_s"])
        r = Receipt(b["request_id"], b["prior_session_id"], b["server_session_id"], t, t,
                    200 <= c["status"] < 300)
        check(r.token not in receipts, "duplicate client")
        receipts[r.token] = r
        feed.append((t, r, None))
    feed.sort(key=lambda x: x[0], reverse=True)
    visible = {}
    retired, tied, children = set(), set(), set()
    seen, initial, last = set(), {}, {}
    usages = Counter()
    result = []
    notice = next(iter(rec["mutations"]), None)
    sent = False
    j = -1
    for pos, event in enumerate(rec["events"]):
        if event["source"] in ("auth", "flow"):
            pending[p.support.identity(event)].append(event)
        elif event["source"] == "http" and event["target"] == "peer":
            pending[event["request_id"]].append(event)
        if not p.direct(event):
            continue
        j += 1
        if event["method"] == "POST" and event["path"] == "/session" and event["status"] == 200:
            continue
        token, key = event["request_id"], event["server_session_before_id"]
        site, now = event["target_scope_id"], p.stamp(event)
        check(site == event["target"] and key not in retired, "reuse")
        number = service.setdefault(site, len(service))
        q = Call(token, key, event["method"], number, p.handler(event["method"], event["path"]))
        op = {"/handoff": "H", "/relay": "J"}.get(event["path"])
        while feed and feed[-1][0] < now:
            _, msg, rank = feed.pop()
            check(rank is None or rank < pos, "later authorization")
            for model in models:
                model.register(msg, position=rank)
                if type(msg) is Receipt and msg.token in seen:
                    model.register(Note(*msg))
        if notice and not sent and p.stamp(notice) < now and notice["from"] in service:
            change = Change(service[notice["from"]], p.ns(notice["completed_s"]), p.stamp(notice))
            for model in models:
                model.register(change)
            sent = True

        # No information about the present response is supplied to issue().
        counts = [model.linked for model in models]
        out = tuple(model.issue(now, site, q, op, position=pos) for model in models)
        check(out == raw[len(result)], "prefix forecast", j)
        a, b, c, e, x, y, z, w = out
        estimates = (a | b, c | e, x | y, z, w)
        first = key not in initial
        g = issued.get(key)
        if first:
            initial[key] = now
            if g is not None:
                parent = g.before
                r = receipts[g.token]
                check(r[:3] == g[:3] and r.ok and g.site == site and parent in last, "binding")
                check(last[parent][0] <= g.stamp <= r.received <= now and
                      last[parent][1] < auth_pos[key] < pos, "event order")
                check(receipts[last[parent][2]].received <= g.stamp, "late predecessor")
                retired.add(parent)
                if r.received == now:
                    tied.add(key)
                if parent in tied:
                    children.add(key)
                    links["immediate_successors"] += 1
                    links["also_tied_child"] += key in tied
                elif parent in children:
                    children.add(key)
                    links["later_successors"] += 1
                    links["also_tied_descendant"] += key in tied
        category = "other"
        if key in tied:
            category = "first" if first else "same_tick" if initial[key] == now else "later"
            if category != "later":
                check(a == c == x and b == e == y and z == w, "retroactive revision")
        elif key in children:
            category = "child" if g.before in tied else "descendant"
        for k, model in enumerate(models):
            joined = model.linked > counts[k]
            if joined:
                check(g is not None and g.stamp <= receipts[g.token].received < now,
                      "unavailable opening")
                links[str(k)+"/links"] += 1
                links[str(k)+"/late"] += int(not first)
            if k in (5, 7) and g:
                check(joined == (key not in visible and now > receipts[g.token].received),
                      "first eligible use")
        if g and now > receipts[g.token].received:
            visible[key] = now
        usages[key] += 1
        result.append((j, category, usages[key], initial[key] == now, estimates))
        last[key] = (now, pos, token)

        # Only now release the current service outcome.
        related = pending.pop(p.support.identity(event), [])
        payload = [event, *related]
        for message in related:
            if message["source"] == "flow":
                payload.extend(pending.pop(message["downstream_request_id"], []))
        (_, origin, value), = p.support.support(payload)
        response = Result(token, event["server_session_after_id"], event["status"],
                          origin == "flow" and bool(value))
        for model in models:
            model.close(response, value if origin == "auth" else None, event["bytes"], origin == "auth")
        seen.add(token)
    check(len(result) == len(raw), "size")
    return result


def count(stats, bit, mask, prior, pos):
    stats.update(n=1, correct=int(mask == bit), excluded=int(not mask & bit),
                 uncertain=int(mask != bit and bool(mask & bit)), changed=int(mask != prior),
                 gained=int(mask == bit and prior != bit), lost=int(mask != bit and prior == bit),
                 new_errors=int(bool(prior & bit) and not mask & bit),
                 repaired=int(not prior & bit and bool(mask & bit)),
                 n_pos=int(pos), correct_pos=int(pos and mask == bit), excl_pos=int(pos and not mask & bit))


def main(root):
    order.provenance(root)
    table = json.loads((HERE/"model299.json").read_bytes())["tables"]["kind"]
    setup = f.model()
    saved = read("forecasts321.json", PIN)
    old = read("forecasts320e.json", OLD)
    results, parts, links = defaultdict(Counter), defaultdict(Counter), Counter()
    children = Counter()
    for i, (rec, new, past) in enumerate(zip(m.source(root), saved, old, strict=True)):
        rows = audit(rec, new, past, setup, table, links)
        ref = reference(rec)
        tags = order.ordering(rec)
        for j, category, ordinal, same_first_time, estimates in rows:
            first = ordinal == 1
            r = ref[j]
            pos = r[0] < r[1]
            for view in ("primary", "ordered"):
                q = r[4] if view == "ordered" and tags[j] == "before" else r[3]
                for name, mask in zip(NAMES, estimates, strict=True):
                    prior = estimates[3] if name == "O" else estimates[0]
                    for group in ("all", str(q), "first" if first else "later"):
                        count(results[f"{view}/both/{name}/{group}"], 1 << q, mask, prior, pos)
                if view == "primary":
                    for name, value in (("U", estimates[0]), ("P", estimates[2])):
                        count(parts[name, category], 1 << q, value, estimates[0], pos)
                    if category in ("child", "descendant") and estimates[2] != estimates[0]:
                        children[i, category, ordinal, same_first_time, estimates[0], estimates[2], pos] += 1
    official = json.loads((HERE/"scores321.json").read_bytes())
    for key, counts in results.items():
        check(all(official["scores"][key][k] == v for k, v in counts.items()), key)
    for k in range(8):
        for kind in ("links", "late"):
            key = str(k)+"/"+kind
            check(links[key] == official["links"]["both/"+key], key)
    capacity = json.loads((HERE/"capacity321.json").read_bytes())["primary"]["total"]
    for group in ("first", "same_tick", "later"):
        check(all(parts["U", group][k] == v for k, v in capacity[group].items()), group)
    print("P vs U", dict(results["primary/both/P/all"]))
    print("P on first and later positions and successor keys")
    for group in ("first", "later", "child", "descendant"):
        print(group, dict(parts["P", group]))
    print("Observed direct and indirect successor links:",
          links["immediate_successors"], links["later_successors"])
    print("Of which themselves tied (classified under first or later):",
          links["also_tied_child"], links["also_tied_descendant"])
    print("Successor differences by record, category, ordinal, time equal to first, prior, new, positive window:",
          dict(children))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
