"""Post hoc re-score, without running any worker or enumerating controller labels."""
from collections import Counter, defaultdict
import json
from check import HERE, check, summary


def alternatives():
    frozen = summary()
    check(frozen == json.loads((HERE / "result.json").read_bytes()))
    bins = defaultdict(Counter)
    source = (HERE / "records.jsonl").read_bytes().splitlines()
    cases = json.loads((HERE / "protocol.json").read_bytes())["cases"]
    for raw, (_,repeat,delay,_,_) in zip(source,cases):
        sample = json.loads(raw)
        side = repeat%2
        at = sample["use"][side]
        # Only the observations captured at the decision boundary.
        bound = at["current"]["reason"] == "same_call"
        open_handle = at["done"] is False
        same = at["same"]
        choices = dict(identity=bound and same, pending=bound and open_handle,
                       both=bound and same and open_handle)
        check(choices["both"] == (len(at["local"])==2))
        # Join the journal after computing every decision.
        ended = sample["effects"][str(side)]["commit"] <= at["read"]
        state = "ended" if ended else "alive"
        low, high = frozen["delays"][str(delay)+"_use"]["overlap_ns"]
        age = at["read"] - sample["packets"][1]["packet"]["issued"]
        bins[state].update(n=1, **choices)
        if low <= age <= high:
            bins[state+"_overlap"].update(n=1, **choices)
    return dict(bins)


if __name__=="__main__":
    for key, counts in sorted(alternatives().items()):
        print(key, dict(counts))
