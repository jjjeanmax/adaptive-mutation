"""379: independent bounded replay. Beyond 2 MiB decoded is exploratory only."""
from calendar import timegm
from collections import Counter
from datetime import datetime
from hashlib import sha256
from http.client import HTTPException
import json
from pathlib import Path
import re
from statistics import median
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zlib


HERE = Path(__file__).parent
ROOT = "https://firefox-ci-tc.services.mozilla.com/api/queue/v1/"
GROUPS = ("eGRmEwo3SimC2v85R-Fslw", "Ku4HB4wbRuarWOr90T2Fcw")
WIRE = 2 << 20
TEXT = 32 << 20
META = re.compile(rb"^\[taskcluster (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z)\] (.*)")
RUN = re.compile(rb"\brun(?:[ _-]?id)?[ :=#]+(\d+)\b", re.I)


def fingerprint(value):
    return sha256(json.dumps(value).encode()).hexdigest()


def ms(value):
    if isinstance(value, bytes):
        value = value.decode("ascii")
    stamp = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    if stamp.microsecond % 1000:
        raise ValueError("precision")
    return 1000*timegm(stamp.timetuple()) + stamp.microsecond//1000


def fetch(path, cap, status):
    """Emit bounded decoded pieces, never read beyond 2 MiB on the wire."""
    status["stream"] = "wire_limit"
    with urlopen(Request(ROOT + path, headers={"Accept-Encoding": "gzip"}), timeout=16) as res:
        remaining = WIRE
        z = None
        first = True
        while remaining:
            piece = res.read(min(remaining, 32768))
            if not piece:
                status["stream"] = "complete" if z is None or z.eof else "incomplete"
                return
            remaining -= len(piece)
            if first:
                first = False
                status["gzip"] = piece.startswith(b"\x1f\x8b")
            while piece:
                if status["gzip"]:
                    if z is None or z.eof:
                        z = zlib.decompressobj(31)
                    block = z.decompress(piece, min(65536, cap))
                    piece = z.unused_data if z.eof else z.unconsumed_tail
                else:
                    block, piece = piece[:cap], b""
                if block:
                    cap -= len(block)
                    yield block
                if cap == 0:
                    status["stream"] = "text_limit"
                    return


def group(gid):
    status = {}
    raw = b"".join(fetch("task-group/" + gid + "/list?limit=24", WIRE, status))
    if status["stream"] != "complete":
        raise ValueError("partial group")
    result = []
    for item in json.loads(raw)["tasks"]:
        s = item["status"]
        tid = s["taskId"]
        if (gid != s["taskGroupId"] or gid != item["task"]["taskGroupId"]
                or not re.fullmatch(r"[A-Za-z0-9_-]{22}", tid)):
            raise ValueError("group binding")
        runs = [r for r in s["runs"] if type(r["runId"]) is int and r["runId"] == 0]
        result.append((tid, runs))
    if len(result) != 24 or len(set(t for t, _ in result)) != 24:
        raise ValueError("cohort")
    return result


def metadata(chunks, status):
    # Keep only a short prefix of a spanning line. Positions denote end of line.
    prefix = b""
    pos = 0
    for chunk in chunks:
        lines = chunk.split(b"\n")
        for part in lines[:-1]:
            pos += len(part) + 1
            header = (prefix + part[:256])[:256].rstrip(b"\r")
            prefix = b""
            if header.startswith(b"[taskcluster "):
                yield pos, header
        prefix = (prefix + lines[-1][:256])[:256]
        pos += len(lines[-1])
    if status["stream"] == "complete" and prefix.startswith(b"[taskcluster "):
        yield pos, prefix.rstrip(b"\r")


def read_task(tid, row):
    attempts = set()
    log = "task/" + tid + "/runs/0/artifacts/public/logs/live_backing.log"
    for pos, line in metadata(fetch(log, TEXT, row), row):
        m = META.match(line)
        if not m:
            continue
        label = m[2]
        if label.startswith(b"Task ID:"):
            token = label[len(b"Task ID:"):].strip()
            if "id_ok" not in row:
                row["id_ok"] = re.match(rb"^" + re.escape(tid.encode()) + rb"(?=$|[\s,;(])", token) is not None
            else:
                row["repeated_id"] = True
            attempts.update(int(x) for x in RUN.findall(token[22:]))
        elif re.match(rb"^(?:Task )?Run(?:[ _-]?ID)?[ :=#]+\d", label, re.I):
            attempts.update(int(x) for x in RUN.findall(label))
        elif label == b"=== Task Starting ===":
            if "B" in row or not row.get("id_ok"):
                row["invalid"] = True
            row["B"] = ms(m[1])
        elif label.startswith(b"Executing command "):
            numbered = re.match(rb"^Executing command\s+#?(\d+)\b", label)
            index = int(numbered[1]) if numbered else None
            stamp = ms(m[1])
            row["numbered"] = row.get("numbered", 0) + int(numbered is not None and "E" not in row)
            prev = row.get("last_number")
            if prev is not None and index == prev + 1 and "E" not in row:
                row.setdefault("gaps", []).append((prev, stamp-row["last_time"]))
            row["last_number"], row["last_time"] = index, stamp
            if "C" in row:
                continue
            if "B" not in row or "E" in row:
                row["invalid"] = True
            row["command0"] = index == 0
            row["C"] = stamp
            row["short"] = pos <= WIRE
        elif label == b"=== Task Finished ===":
            if "E" in row or "C" not in row:
                row["invalid_end"] = True
            row["E"] = ms(m[1])
            row["prefix_e"] = pos <= WIRE
    row["run_marker"] = "absent" if not attempts else "zero" if attempts == {0} else "conflict"


def numbers(values):
    if not values:
        return {"n": 0}
    return dict(n=len(values), low=min(values), high=max(values), median=median(values))


def difference(rows, before, after, threshold):
    values = [r[after] - r[before] for r in rows if before in r and after in r]
    return dict(**numbers(values), above=sum(v > threshold for v in values),
                lower=sum(v - 1000 > threshold for v in values),
                upper=sum(v + 1000 > threshold for v in values))


def summary(rows, expected=None):
    starts = [r for r in rows if r.get("id_ok") and r.get("command0") and r.get("short")
              and not r.get("invalid") and not r.get("repeated_id")
              and r.get("run_marker") in ("absent", "zero") and r["C"] >= r["B"]]
    ends = [r for r in starts if "E" in r and "R" in r and r["E"] >= r["C"]
            and not r.get("invalid_end")]
    old = [r for r in ends if r["prefix_e"]]
    added = [r for r in ends if not r["prefix_e"]]
    result = dict(n=len(rows), first_id_match=sum(bool(r.get("id_ok")) for r in rows),
                  at_least_two=sum(r.get("numbered", 0) >= 2 for r in starts),
                  command_zero=sum(bool(r.get("command0")) for r in rows),
                  attempt_zero=sum("attempt0" in r for r in rows),
                  run_log=Counter(r.get("run_marker", "unknown") for r in rows),
                  gzip=sum(bool(r.get("gzip")) for r in rows),
                  streams=Counter(r.get("stream", "absent") for r in rows),
                  ordered_pairs=len(starts), lead_ms=numbers([r["C"]-r["B"] for r in starts]),
                  original_ER=difference(old, "E", "R", 250),
                  additional_ER=difference(added, "E", "R", 250),
                  extended_ER=difference(ends, "E", "R", 250))
    for name in ("consecutive", "zero_to_one"):
        gaps = [(i, dt) for i, row in enumerate(starts) for j, dt in row.get("gaps", ())
                if name == "consecutive" or j == 0]
        result[name] = dict(**numbers([dt for _, dt in gaps]), tasks=len({i for i, _ in gaps}),
                            **{"above_" + str(d): sum(dt > d for _, dt in gaps) for d in (1, 10, 250)})
    if expected is not None:
        result["start_pairs"] = fingerprint([(r["pos"], r["B"], r["C"]) for r in starts])
        result["end_pairs"] = fingerprint([(r["pos"], r["E"], r["R"]) for r in ends])
        checks = dict(start_pairs=result["start_pairs"] == expected["start_pairs"],
                      lead=result["lead_ms"] == expected["lead_ms"],
                      ER=result["original_ER"] == expected["ER"])
        checks.update({pair: difference(starts, *pair, 0) == expected[pair]
                       for pair in ("PB", "PC", "SB", "SC")})
        early = difference(starts, "S", "C", 1)
        checks["at_1ms"] = {k: early[k if k != "nominal" else "above"]
                            for k in ("n", "nominal", "lower", "upper")} == expected["premature_at_1ms"]
        sensitivity = {}
        for d in (1, 10, 50, 100, 249, 250):
            counts = {}
            for name, shift in (("lower", -1), ("nominal", 0), ("upper", 1)):
                for suffix in ("", "_lost"):
                    counts[name + suffix] = sum(r["B"] + d < r["C"] + shift and d < 250 and
                                                (not suffix or r["pos"] % 4 != 0) for r in starts)
            sensitivity[str(d)] = counts
        checks["delays"] = sensitivity == expected["sensitivity"]
        result["matches_primary"] = checks
    return result


def error_code(exc):
    return "http_" + str(exc.code) if isinstance(exc, HTTPError) else type(exc).__name__


def main():
    out = HERE / "audit379.json"
    if out.exists() or sys.argv[1:] != ["--write"]:
        raise SystemExit("Require --write and a new destination")
    primary = json.loads((HERE / "results379.json").read_text("utf8"))
    report = {"scope": "independent replay plus exploratory extended end coverage", "groups": []}
    combined = []
    for gid, baseline in zip(GROUPS, primary, strict=True):
        if baseline["group"] != gid:
            raise ValueError("binding")
        try:
            records = group(gid)
        except (OSError, HTTPException, zlib.error, KeyError, ValueError) as exc:
            report["groups"].append({"issue": error_code(exc)})
            continue
        digest = fingerprint([tid for tid, _ in records])
        if digest != baseline["selection"]:
            report["groups"].append(dict(selection=digest, issue="selection_changed"))
            continue
        rows = []
        for pos, (tid, runs) in enumerate(records, 1):
            row = {"pos": pos}
            rows.append(row)
            if len(runs) != 1:
                row["stream"] = "run_count"
                continue
            row["attempt0"] = True
            try:
                for key, name in zip("PSR", ("scheduled", "started", "resolved"), strict=True):
                    if runs[0].get(name):
                        row[key] = ms(runs[0][name])
                read_task(tid, row)
            except (OSError, HTTPException, zlib.error, KeyError, ValueError) as exc:
                row["stream"] = error_code(exc)
        combined.extend(rows)
        report["groups"].append(dict(selection=digest, **summary(rows, baseline)))
    report["total"] = summary(combined)
    with out.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, sort_keys=True, indent=2)
        f.write("\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
