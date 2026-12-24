"""Dense receiver view after prediction, on the saved nanosecond time axis."""
from bisect import bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from held108 import DUE, HORIZON, STEP, comparison, latest, require


def _timeline(calls):
    """Recover packet clocks. Different requests may be answered in one packet."""
    require(len(calls) == 477, "incomplete dense grid")
    packets = {}
    answers = []
    for i, (cut, at, _, off, q) in enumerate(calls):
        require(type(cut) is int and cut == (i+4)*STEP and type(at) is int
                and type(off) is int and 0 <= off <= 2 and i+off < len(calls)
                and type(q) is int and 0 <= q <= 6, "invalid response")
        require(packets.setdefault(i+off, at) == at, "inconsistent packet time")
        answers.append((i+off, q))
    stamps = [packets[j] for j in sorted(packets)]
    require(all(a <= b for a, b in zip(stamps, stamps[1:])), "packet order")
    # latest handles arrival order, supersession at equal times and the 24 s cut.
    return latest(answers, packets)


def visible(calls, ref):
    """Score one dense stream. Durations start at its first reference label.

    The raw response in column five is authoritative. Column three may have
    been guarded on a different clock. Only positive holding intervals count.
    q45_hit_delay_ns sums the delays of timely transitions, not all transitions.
    """
    held, status = _timeline(calls)
    times = [at for at, _, _ in held]
    ts, qs = ref
    require(len(ts) == len(qs) > 0 and 0 <= ts[0] < 4*STEP
            and all(type(t) is int or isinstance(t, Decimal) and t.is_finite() for t in ts)
            and all(a < b for a, b in zip(ts, ts[1:]))
            and all(type(q) is int and 0 <= q < 6 for q in qs)
            and all(a != b for a, b in zip(qs, qs[1:])), "invalid reference")
    out = Counter(q45_n=0, q45_hit=0, q45_miss=0, q45_late=0,
                  q45_hit_delay_ns=0, unlabelled_ns=ts[0])
    with localcontext() as ctx:
        ctx.prec = 60
        for j, (a, q) in enumerate(zip(ts, qs, strict=True)):
            if a >= HORIZON:
                break
            if q not in (0, 5):
                continue
            b = min(ts[j+1], HORIZON) if j+1 < len(ts) else HORIZON
            spans = comparison(a, b, held)
            require(spans.total() == b-a, "unassigned duration")
            initial = max(0, min(b, times[0] if times else HORIZON)-a)
            correct = spans[f"q{q}"]
            wrong = b-a-correct-spans["unknown"]-spans["none"]
            require(wrong >= 0 and initial <= spans["none"], "invalid holding time")
            out[f"q{q}_ns"] += b-a
            out[f"q{q}_correct_ns"] += correct
            out[f"q{q}_wrong_ns"] += wrong
            out[f"q{q}_unknown_ns"] += spans["unknown"]
            out[f"q{q}_none_ns"] += spans["none"]
            out[f"q{q}_initial_ns"] += initial
            out[f"q{q}_expired_ns"] += spans["none"]-initial
            if q != 5 or not j or qs[j-1] != 4:
                continue
            out["q45_n"] += 1
            # A pre-transition request can hold the right answer but cannot
            # establish recognition of the transition. Skip expired answers.
            for k in range(bisect_right(times, a), len(held)):
                at, index, reply = held[k]
                if at >= b:
                    break
                if reply == 5 and calls[index][0] > a and status[index] == "held":
                    if at <= a+DUE:
                        out["q45_hit"] += 1
                        out["q45_hit_delay_ns"] += at-a
                    else:
                        out["q45_late"] += 1
                    break
        out["q45_miss"] = out["q45_n"]-out["q45_hit"]-out["q45_late"]
    return out
