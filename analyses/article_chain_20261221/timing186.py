"""Диагностика порядка и времени по сохранённому журналу 185 без меток задач."""
from argparse import ArgumentParser
from base64 import b64decode
from collections import Counter, defaultdict
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from zlib import decompress

HERE = Path(__file__).resolve().parent
CLOCK = "bda3887b6d7ae7448bb0df35b2027c416bb64a44bcbfe87afd1255c585400ab5"
SCORE = "a5d71d6cd6e5aebd0337870bc3eefabea3193cdee05b68aece037d1816f03e7c"
NAMES = ["control", "cell", "bound", "guard", "repeat"]
STEP = 100
LIMIT = 250_000_000
CLOSED = ("by_first_begin", "during_prior_positions", "by_current_entry")
REASONS = (*CLOSED, "one_step", "sampling", "absent", "delivered")
PREFIX = ("arrival", "encode", "compute", "commit", "return", "decode", "prepare")


def check(ok):
    if not ok:
        raise ValueError("Нарушена целостность архива или не совпали результаты пересчёта")


def read(name, expected):
    data = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    check(sha256(data).hexdigest() == expected)
    return json.loads(data)


def check_rows(arms):
    count = len(arms[0][0][1])
    check(1 <= count <= 3 and len(arms) == 5)
    for k, ((head, rows), _, payload, _, results) in enumerate(arms):
        check(head[3] == 0 and len(rows) == len(results) == count)
        previous = head[1]
        for j, row in enumerate(rows):
            check(arms[0][4][j][2:] == results[j][2:])
            if k in (0, 4):
                check(row[1:5] == [None]*4 and row[10:] == [0, 0])
                times = [row[0], *row[5:10]]
            else:
                check(row[11] in (0, 1) and row[10] == (payload[j] if row[11] else 63))
                times = row[:10]
            check(all(type(t) is int and t >= 0 and t % STEP == 0 for t in times))
            check(previous <= times[0] and times == sorted(times) and times[-1] <= head[5])
            previous = times[-1]
    return count


def timing(arm, control, j):
    (head, rows), back, *_ = arm
    issued, decoded, returned, _, arrival, _, _, ready = head
    first = rows[0][0]
    checkpoints = [arrival, back, issued, ready, returned, decoded, first]
    check(checkpoints == sorted(checkpoints))
    row = rows[j]
    begin, entry, sample, _, initial = row[:5]
    use = row[7]
    external = control[j][7]
    deadline = min(initial, use, LIMIT, external)
    possible = entry + STEP < deadline
    if deadline <= first:
        reason = "by_first_begin"
    elif deadline <= begin:
        reason = "during_prior_positions"
    elif deadline <= entry:
        reason = "by_current_entry"
    elif not possible:
        reason = "one_step"
    elif not entry < sample < deadline:
        reason = "sampling"
    elif not row[11]:
        reason = "absent"
    else:
        reason = "delivered"

    # Сдвиг всех собственных меток данной позиции на один и тот же интервал.
    # У контроля можно оставить фактическое время или вычесть его собственную очередь.
    shift = begin - first
    other_shift = control[j][0] - control[0][0]
    shifted = entry - shift + STEP
    own = min(initial - shift, use - shift, LIMIT)
    fixed = shifted < min(own, external)
    symmetric = shifted < min(own, external - other_shift)
    check(fixed >= possible and fixed >= symmetric)
    check(j or possible == fixed == symmetric)
    counts = Counter(n=1, closed=int(deadline <= entry), possible=int(possible),
                     shift_estimator_only=int(fixed), shift_both=int(symmetric), **{reason: 1})
    if deadline <= first:
        # При равенстве границе отнести срок к самому раннему достигнутому рубежу.
        stage = next(label for label, tick in zip(PREFIX, checkpoints, strict=True) if deadline <= tick)
        counts["prefix_" + stage] += 1
    return counts


def compare_controls(order, control, repeat, j):
    a = int(control[j][0] >= repeat[j][7])
    b = int(repeat[j][0] >= control[j][7])
    first = order.index(0) < order.index(4)
    return ("zero_first" if first else "four_first"), Counter(
        n=1, control_closed=a, repeat_closed=b,
        earlier_closed=a if first else b, later_closed=b if first else a)


def balanced(cells):
    # Одинаковый вес обоих порядков при любом фактическом числе запросов.
    early, late = cells["zero_first"], cells["four_first"]
    check(early + late == cells["all"])
    rates = {}
    for key in ("earlier_closed", "later_closed", "control_closed", "repeat_closed"):
        rate = (Fraction(early[key], early["n"]) + Fraction(late[key], late["n"])) / 2
        rates[key] = str(rate)
    return dict(counts=cells, equal_weight_rates=rates)


def results(cells, score, name, minimum):
    total, first, later = (cells[pos] for pos in ("all", "first", "later"))
    check(first + later == total and cells["second"] + cells["third"] == later)
    check(cells["before_control"] + cells["after_control"] == total)
    windows = score["windows"][name]
    for key in ("n", "closed", "one_step", "sampling", "absent", "delivered"):
        check(total[key] == windows.get(key, 0))
    check(total["possible"] == windows["primary_possible"])
    check(total["closed"] == windows["first_closed"])
    for cell in cells.values():
        check(sum(cell[key] for key in REASONS) == cell["n"])
        check(sum(cell[key] for key in CLOSED) == cell["closed"])
        check(sum(cell["prefix_" + stage] for stage in PREFIX) == cell["by_first_begin"])
        check(cell["possible"] == cell["n"] - cell["closed"] - cell["one_step"])
        for key in (*REASONS, *("prefix_" + stage for stage in PREFIX)):
            cell.setdefault(key, 0)
    for key, label in (("all", "all"), ("first", "first"), ("later", "later"),
                       ("before_control", "earlier"), ("after_control", "later_arm")):
        ref = score["scores"][name + "/" + label]
        check(all(ref[k] == cells[key][k] for k in ("n", "delivered")))
        cells[key]["original_primary"] = ref["primary"]
    ceiling = first["possible"] + later["n"]
    check(total["shift_estimator_only"] <= ceiling)
    return dict(positions=cells, perfect_later_fixed_first_windows=ceiling,
                perfect_later_fixed_first_answers=first["original_primary"] + later["n"],
                minimum_shortfall_fixed_first_windows=max(0, minimum - ceiling))


def report():
    doc = read("times185.json", CLOCK)
    score = read("score185.json", SCORE)
    check(doc["names"] == NAMES and doc["seed"] == 185301 and score["time"] == CLOCK)
    rng = Random(doc["seed"])
    tags = [f"{mode}/{size}" for mode in ("clean", "single", "bursts") for size in (256, 1)]
    arms_data = {tag: {k: defaultdict(Counter) for k in (1, 2, 3)} for tag in tags}
    pairs = {tag: defaultdict(lambda: defaultdict(Counter)) for tag in tags}
    widths = {tag: Counter() for tag in tags}
    for run in range(12):
        for tag in tags:
            blob = doc["batches"].pop(f"{tag}/{run}")
            tape = json.loads(decompress(b64decode(blob, validate=True)))
            for order, arms in tape:
                expected = list(range(5))
                rng.shuffle(expected)
                check(order == expected)
                width = check_rows(arms)
                widths[tag][width] += 1
                control, repeat = (arms[k][0][1] for k in (0, 4))
                for j in range(width):
                    labels = ("all", "first") if j == 0 else ("all", "later", "second" if j == 1 else "third")
                    side, crossed = compare_controls(order, control, repeat, j)
                    for pos in labels:
                        pairs[tag][pos][side].update(crossed)
                        pairs[tag][pos]["all"].update(crossed)
                    for k in (1, 2, 3):
                        counts = timing(arms[k], control, j)
                        rel = "before_control" if order.index(k) < order.index(0) else "after_control"
                        for pos in (*labels, rel):
                            arms_data[tag][k][pos].update(counts)
    check(not doc["batches"])
    output = {}
    for tag in tags:
        check(widths[tag] == {1: 4203, 2: 866, 3: 51})
        check(dict(pairs[tag]["all"]["all"]) == score["controls"][tag + "/all"])
        counts = [score["scores"][f"{tag}/bound/q{q}"]["n"] for q in range(6)]
        minimum = [(4*n+4)//5 for n in counts]
        check(sum(counts) == 6088 and sum(minimum) == 4872)
        output[tag] = dict(group_widths=widths[tag], phase_counts=counts, minimum_by_phase=minimum,
                           minimum=sum(minimum), controls={p: balanced(v) for p, v in pairs[tag].items()},
                           forecasts={NAMES[k]: results(cells, score, tag+"/"+NAMES[k], sum(minimum))
                                      for k, cells in arms_data[tag].items()})
    return dict(time=CLOCK, score=SCORE, step_ns=STEP, limit_ns=LIMIT, diagnostic_only=True,
                corporate_validation=None, original_timing_passed=score["timing_passed"], series=output)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--write", action="store_true")
    target = HERE / "timing186.json"
    text = json.dumps(report(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    if parser.parse_args().write:
        target.write_text(text, encoding="utf-8", newline="\n")
    else:
        check(target.read_text(encoding="utf-8") == text)
    print("Сверены 182 640 чтений, сроки трёх вариантов и порядок двух контролей.")
