"""Retrospective coverage audit for one public incident. No user-level output."""
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen


REV = "ba9adb9323517e8e677c774fbfc58364566df43b"
BASE = f"https://raw.githubusercontent.com/nomad-xyz/hack-data/{REV}/"
FILES = {
    "data/hack/receive_events.json":
        "c1018b4cc5890a917fb9d4caae7ae43504eda91d8cda8233eb20d3580d3c929a",
    "analysis/hack/transaction_hashes_by_addr.json":
        "3b8c2091ec7bb60bab18453c40f06ed50f284dd6966a64475bd3a9827481de34",
    "data/bad_actors-amt_by_addr_token-as_of_11112022.json":
        "3af06d17e7da86e9d9d6a09793e42f0be043f224073b717667680e056ab14cf0",
    "data/white_hats_as_of_11112022.json":
        "7bf495e02ef364a8009a9bdbc4a9310fd7c793db695fee5227c138d3eba486e8",
    "data/recovery/transfer_events.json":
        "4c843f5ceb9978c4c13a12e1e7cf680b2debd7d419668d5e7ef7ecb2da47c790",
}
OUT = Path(__file__).with_suffix(".json")


def require(ok, label):
    if not ok:
        raise ValueError(label)


def fetch(path):
    with urlopen(BASE + path, timeout=30) as reply:
        raw = reply.read(2_000_000)
    require(sha256(raw).hexdigest() == FILES[path], "source file changed")
    return json.loads(raw)


def normalized(d):
    result = {k.lower(): v for k, v in d.items()}
    require(len(d) == len(result), "key collision")
    return result


def recipient(row):
    return row["tokenRecipient"].lower()


def transaction(row):
    return row["transactionHash"].lower()


def profile(row):
    return (row["event"], row["emittedAt"], row["to"].lower(),
            row["tokenAddress"].lower(), int(row["amount"]))


def bounds(groups):
    """Exact optimum for deterministic answers depending ONLY on a group key.

    Groups contain [TRM, other]. A prediction may be either label or both.
    We keep both exclusion counts and the Pareto frontier of attainable hits.
    Pure groups can always be answered correctly.
    """
    a, b = map(sum, zip(*groups, strict=True))
    require(a and b, "two labels required")
    sure_a = sum(x for x, y in groups if not y)
    sure_b = sum(y for x, y in groups if not x)
    states = {(0, 0): {(sure_a, sure_b)}}
    for x, y in groups:
        if not (x and y):
            continue
        choices = defaultdict(set)
        for (miss_a, miss_b), outcomes in states.items():
            choices[miss_a, miss_b].update(outcomes)
            if 20 * (miss_b + y) <= b:
                choices[miss_a, miss_b + y].update((i + x, j) for i, j in outcomes)
            if 20 * (miss_a + x) <= a:
                choices[miss_a + x, miss_b].update((i, j + y) for i, j in outcomes)
        states = {}
        for misses, outcomes in choices.items():
            max_b = -1
            keep = set()
            for i, j in sorted(outcomes, reverse=True):
                if j > max_b:
                    keep.add((i, j))
                    max_b = j
            states[misses] = keep
    best = max(min(Fraction(i, a), Fraction(j, b))
               for outcomes in states.values() for i, j in outcomes)
    return [best.numerator, best.denominator]


def measure(rows, listed):
    def group(fn):
        counts = defaultdict(lambda: [0, 0])
        for r in rows:
            counts[fn(r)][0 if recipient(r) in listed else 1] += 1
        groups = list(counts.values())
        return {"groups": len(groups),
                "mixed_groups": sum(bool(a and b) for a, b in groups),
                "disjoint_pairs": sum(min(pair) for pair in groups),
                "best_min_at_five_percent": bounds(groups)}
    return {"recipients": len(rows),
            "listed": sum(recipient(r) in listed for r in rows),
            "profile": group(profile),
            "profile_block": group(lambda r: (profile(r), r["blockNumber"])),
            "profile_from": group(lambda r: (profile(r), r["from"].lower()))}


def calculate():
    events, index, other, listed, recovery = map(fetch, FILES)
    index, other, listed = map(normalized, (index, other, listed))
    require(not (other.keys() & listed.keys()), "conflicting status")
    require(all(r["event"] == "receive" and not r["removed"] for r in events), "events")
    require(Counter((recipient(r), transaction(r)) for r in events) ==
            Counter((k, h.lower()) for k, hashes in index.items() for h in hashes),
            "operator index")
    require(all(k == r["Recipient_Address"].lower() for k, r in listed.items()), "TRM key")
    require(set(index) <= (other.keys() | listed.keys()), "missing label")
    require(max(r["blockNumber"] for r in events) <
            min(int(r["blockNumber"]) for r in recovery), "outcome ordering")
    events.sort(key=lambda r: (r["blockNumber"], r["transactionIndex"]))
    by_user = {recipient(r): r for r in reversed(events)}
    size = Counter(map(transaction, events))
    require(len({(recipient(r), r["blockNumber"], r["transactionIndex"]) for r in events})
            == len(events), "ambiguous first event")
    first = [r for r in by_user.values() if size[transaction(r)] == 1 and r["to"]]
    require(len({transaction(r) for r in first}) == len(first), "transaction reused")
    # Some cells concatenate multiple transaction references.
    links = {}
    for z, row in listed.items():
        cell = " ".join(row["Recovery_Txns"])
        require(not re.sub(r"0x[0-9a-fA-F]{64}", "", cell).strip(", "), "reference format")
        links[z] = set(re.findall(r"0x[0-9a-f]{64}", cell.lower()))
    reference_count = Counter(h for hs in links.values() for h in hs)
    transfers = {transaction(r): r for r in recovery}
    require(len(transfers) == len(recovery), "transfer ambiguity")
    senders = Counter(r["from"].lower() for r in recovery)

    def matches(z):
        return [transfers[h] for h in links.get(z, ()) if h in transfers]

    def direct(z):
        return [r for r in matches(z) if r["from"].lower() == z]

    def exact(r):
        z = recipient(r)
        if len(index[z]) != 1:
            return False
        if z in other:
            return not senders[z]
        return (senders[z] == 1 and len(links[z]) == 1 and
                any(q["contractAddress"].lower() == r["tokenAddress"].lower()
                    and int(q["value"]) == int(r["amount"])
                    and reference_count[transaction(q)] == 1 for q in direct(z)))

    strict = [r for r in first if exact(r)]
    return {
        "source": REV, "events": len(events), "transactions": len(size),
        "multi": sum(n > 1 for n in size.values()),
        "recipients": len(index), "listed": len(listed), "other": len(other),
        "listed_join": len(listed.keys() & index.keys()),
        "other_join": len(other.keys() & index.keys()),
        "first_single": sum(size[transaction(r)] == 1 for r in by_user.values()),
        "transfer_events": len(transfers), "linked_transfer_ids": len(reference_count.keys() & transfers.keys()),
        "recipients_with_link": sum(bool(matches(z)) for z in index),
        "recipients_with_direct_link": sum(bool(direct(z)) for z in index),
        "other_in_transfer_senders": len(other.keys() & senders.keys()),
        "other_sender_events": sum(senders[k] for k in other),
        "first": measure(first, listed), "single_exact": measure(strict, listed),
        "single_exact_from_recipient": measure(
            [r for r in strict if r["from"].lower() == recipient(r)], listed),
    }


if __name__ == "__main__":
    require(sys.argv[1:] in (["--write"], ["--verify"]), "choose --write or --verify")
    result = calculate()
    if sys.argv[1] == "--write":
        with OUT.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(result, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
    require(result == json.loads(OUT.read_text("utf-8")), "aggregate mismatch")
    print(result)
