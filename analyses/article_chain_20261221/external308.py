"""Case 2 / Fig. 3. Check ordering of first visible marks, not the action times."""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import struct
from urllib.request import urlopen
import zlib

SHA = "d9493e264bfb45e10250983805e6a98c64921cf9e4cc710fbe6932f0c85151bc"
FIGURE = ("https://assets.crowdstrike.com/is/image/crowdstrikeinc/Blog-Apereo-3?"
          "fmt=png-alpha&hei=245&op_usm=3.0%2C0.3%2C2%2C0&qlt=95%2C0&resMode=sharp2&wid=1430")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(data):
    """Decode only this fixed, digest-checked RGBA timeline, in memory."""
    require(hashlib.sha256(data).hexdigest() == SHA, "changed chart, review before use")
    require(struct.unpack(">IIBBBBB", data[16:29]) == (1430, 245, 8, 6, 0, 0, 0), "PNG format")
    pos = 8
    compressed = bytearray()
    while pos < len(data):
        size, tag = struct.unpack_from(">I4s", data, pos)
        if tag == b"IDAT":
            compressed.extend(data[pos + 8:pos + 8 + size])
        pos += size + 12
    raw = zlib.decompress(compressed)
    width = 1430 * 4
    require(len(raw) == 245 * (1 + width), "wrong size")
    previous = bytearray(width)
    for pos in range(0, len(raw), width + 1):
        method = raw[pos]
        line = bytearray(raw[pos + 1:pos + 1 + width])
        for i in range(width):
            a = line[i - 4] if i >= 4 else 0
            b = previous[i]
            c = previous[i - 4] if i >= 4 else 0
            if method == 4:
                p = a + b - c
                da, db, dc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if da <= min(db, dc) else b if db <= dc else c
            else:
                pred = (0, a, b, (a + b) // 2)[method]
            line[i] = (line[i] + pred) % 256
        yield [255 - (255 - r) * alpha // 255
               for r, alpha in zip(line[::4], line[3::4])]
        previous = line


def starts(red, cutoff):
    return [x for x in range(76, 1418) if red[x] < cutoff <= red[x - 1]]


def review_chart(data):
    with urlopen(FIGURE, timeout=15) as result:
        require(result.geturl() == FIGURE and result.status == 200, "unexpected response")
        red = list(rows(result.read(100_000)))
    axis = starts(red[128], 244)
    require([axis[0], axis[-1]] == data["axis_x"], "axis changed")
    for threshold, pair in data["start_x_by_cutoff_host1_host2"].items():
        pairs = [[starts(red[y], int(threshold))[0], starts(red[y + 32], int(threshold))[0]]
                 for y in range(165, 178)]
        require(len(pairs) == data["row_pairs_per_cutoff"] and all(p == pair for p in pairs),
                "first marks changed")


def seconds(labels):
    t1, t2 = [datetime.strptime(t, "%H:%M") for t in labels]
    return int((t2 - t1).total_seconds())


def calculate(data):
    x1, x2 = data["axis_x"]
    scale = seconds(data["axis_ticks_utc"]) / (x2 - x1)
    pairs = data["start_x_by_cutoff_host1_host2"]
    require(set(pairs) == {"60", "100", "150", "200"}, "unexpected thresholds")
    gaps = [a - b for a, b in pairs.values()]
    require(min(gaps) > 0 and data["prose_order_of_compromise"] == ["HOST1", "HOST2"],
            "review ordering")
    limits = [min(gaps), max(gaps)]
    return {"incident_span_minutes": seconds(data["incident_minutes_utc"]) // 60,
            "first_marks_order": ["HOST2", "HOST1"],
            "first_mark_gap_pixel_range": limits,
            "second_range_at_chart_scale": [round(x * scale, 1) for x in limits],
            "pixel_milliseconds": round(1000 * scale, 1)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", action="store_true", help="Recheck the public figure in memory")
    args = parser.parse_args()
    data = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
    require(data["sha256"] == SHA and data["timeline_figure_3"] == FIGURE, "wrong figure")
    if args.chart:
        review_chart(data)
    outcome = calculate(data)
    require(outcome == data["expected"], "unexpected result")
    print(json.dumps({"figure_rechecked": args.chart, **outcome}, indent=2))


if __name__ == "__main__":
    main()
