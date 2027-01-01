"""Recheck aggregate facts only. No packages, production endpoints, or local raw logs."""
import argparse
import base64
from datetime import datetime, timezone
from html import unescape
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen

OUT = Path(__file__).with_name("external452.json")
GITHUB = "https://github.blog/security/vulnerability-research/how-we-found-and-fixed-a-rare-race-condition-in-our-session-handling/"
ZULIP = "https://blog.zulip.com/2021/03/20/zulip-cloud-security-incident/"
SECTIGO = "https://bugzilla.mozilla.org/rest/bug/1977253/comment"
PUBLIC_DOC = "https://crt.sh/?d=19564446351"
LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"


def require(ok, label):
    if not ok:
        raise ValueError(f"Check public source or assumption: {label}")


def read(url):
    request = Request(url, headers={"User-Agent": "lab02/metadata-recheck (Python)"})
    with urlopen(request, timeout=60) as f:
        data = f.read(4_000_001)
    require(0 < len(data) <= 4_000_000, "response size")
    return data


def page(url):
    return " ".join(unescape(re.sub(r"<[^>]*>", " ", read(url).decode())).split())


def github():
    report = page(GITHUB)
    facts = ["only the cookies in the response to the user were wrong",
             "In one case, the two requests were handled sequentially",
             "In the second case, there were two other requests in between"]
    require(all(x in report for x in facts), "GitHub sequence")
    # Manual coding of just the two documented cases, not the population.
    gaps = [0, 2]
    return {"reported_pairs": len(gaps), "adjacent": gaps.count(0),
            "intervening_requests_max": max(gaps)}


def zulip():
    report = page(ZULIP)
    rows = [int(x) for x in re.findall(r"\b(\d+) times, (?:users|browser clients)", report)]
    require(len(rows) == 3 and "fetch real-time updates" in report, "Zulip event types")
    require("only 3 erroneous cache hits" in report, "residual log entries")
    schedule = re.findall(r"At (\d\d:\d\d), we (?:undid|reconfigured|purged)", report)
    require(schedule == ["18:20", "18:41", "18:46", "22:49"], "Zulip response timeline")
    times = [datetime.strptime(t, "%H:%M") for t in schedule]
    return {"opening": rows[0], "history": rows[1], "events": rows[2], "total": sum(rows),
            "history_and_events": sum(rows[1:]), "residual_after_1900": 3,
            "rollback_to_reconfiguration_minutes": (times[2] - times[0]).seconds // 60}


def sectigo():
    # Parse public timestamp fields only. No signature or inclusion verification.
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID

    report = json.loads(read(SECTIGO))["bugs"]["1977253"]["comments"][2]["text"]
    require("19564446351" in report and "incorrect ID is entered" in report, "Sectigo case")
    require("2025-07-10" in report and "2025-07-11" in report, "Sectigo dates")
    timeline = report.split("Timeline", 1)[1]
    require("16:33:17 We receive a certificate request" in timeline, "original order")
    day = timeline.split("2025-07-10", 1)[1].split("2025-07-11", 1)[0]
    times = re.findall(r"^\s*[-*]\s+(\d\d:\d\d) ", day, re.M)
    require(times == ["05:00", "05:02", "05:03", "06:48", "10:14", "14:16", "15:34", "19:52"],
            "Sectigo sequence")
    ordered = [datetime.fromisoformat("2025-07-10T" + t + ":00+00:00") for t in times]
    raw = read(PUBLIC_DOC)
    doc = (x509.load_pem_x509_certificate(raw) if raw.startswith(b"-")
           else x509.load_der_x509_certificate(raw))
    scts = doc.extensions.get_extension_for_oid(ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS).value
    logs = {base64.b64decode(log["log_id"]): op["name"]
            for op in json.loads(read(LOG_LIST))["operators"] for log in op.get("logs", [])}
    offsets = sorted(round((s.timestamp.replace(tzinfo=timezone.utc) - ordered[2]).total_seconds() * 1000)
                     for s in scts)
    require(all(0 <= t < 60000 for t in offsets) and offsets, "SCTs in reported minute")
    return {"scts": len(offsets), "operators": len({logs[s.log_id] for s in scts}),
            "spread_ms": offsets[-1] - offsets[0],
            "earliest_sct_after_issue_minute_start_ms": offsets[0],
            "earliest_sct_after_change_minute_start_ms":
                round((ordered[2] - ordered[1]).total_seconds() * 1000) + offsets[0],
            "validity_lead_to_first_sct_ms":
                round((ordered[2] - doc.not_valid_before_utc).total_seconds() * 1000) + offsets[0],
            "issue_to_customer_report_minute_difference": (ordered[3] - ordered[2]).seconds // 60,
            "replacement_to_revocation_minute_difference": (ordered[6] - ordered[5]).seconds // 60}


def validate(data):
    g, z, s = (data[k] for k in ("github", "zulip", "sectigo"))
    require(g["reported_pairs"] == 2 and g["adjacent"] == 1, "pairs")
    require(z["total"] == z["opening"] + z["history_and_events"] == 3560, "Zulip sum")
    require(z["history"] + z["events"] == z["history_and_events"], "two response types")
    require(s["scts"] == 3 and s["operators"] == 2, "SCT count")
    require(s["earliest_sct_after_change_minute_start_ms"] -
            s["earliest_sct_after_issue_minute_start_ms"] == 60000, "minute offset")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--collect", action="store_true", help="recreate aggregate JSON")
    mode.add_argument("--verify", action="store_true", help="compare with public metadata")
    args = parser.parse_args()
    saved = None if args.collect else json.loads(OUT.read_text(encoding="utf-8"))
    data = {"github": github(), "zulip": zulip(), "sectigo": sectigo()} if args.collect or args.verify else saved
    validate(data)
    if args.collect:
        OUT.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if args.verify:
        require(data == saved, "metadata comparison")
    print("OK", "public sources" if args.collect or args.verify else "offline aggregate checks")
