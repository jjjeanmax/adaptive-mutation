"""Cloud log coverage and timing only. Runs offline unless --verify is set."""
import argparse
from datetime import datetime
from hashlib import sha256
from html.parser import HTMLParser
import json
import re
from urllib.request import build_opener, HTTPRedirectHandler, Request

URLS = (
    "https://www.todyl.com/blog/investigation-unauthorized-access-through-the-connectwise-cloud-backup-microsoft-365-app",
    "https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access",
    "https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/",
    "https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview",
)
# Fixed public statements, normalized for whitespace. In the gap description,
# retain the dates/durations only. Do not retain tenant references.
DIGEST = (
    "c81bb4c2ee9d0831bc62f67c874fa0467644dede0f0d9d2b9f8e158e7eec1071",
    "f28c1c8f59830e4e1a5c47978221eef482f51cee9ee1d5ff0ba82877400b92c6",
    "911f57ecf75d42de7a887108890c9a2152799cbcd3c8915c0097320b507b8718",
    "2c3eae83c818e0dfed7f67bf4c7e15708f3c973cca998c76d75e1868cdfb544d",
)
PATTERNS = (
    (r"sign-ins occurred on October [^\.]+\.",
     r"\d+-minute gap between .{0,14}\(\d\d:\d\d\) and .{0,14}\(\d\d:\d\d\)",
     r"successful application sign-ins, [^.]+\.",
     r"nine target tenants [^.]+\.",
     r"Tenants without an active backup subscription\. [^.]+\.",
     r"Tenants with an active backup subscription\. [^.]+\.",
     r"MicrosoftGraphActivityLogs, which [^.]+\."),
    (r"unsuccessfully targeting a narrow scope of [^.]+\.",
     r"on October 15 between \d\d:\d\d:\d\d [^.]+\.",
     r"The second sweep hit [^.]+\.",
     r"In the same window it made [^\.]+\.",
     r"Six of the changes [^.]+\.",
     r"used to sign in seven times [^.]+\.",
     r"Microsoft does not log everything [^.]+\."),
    (r"the AI agents \(on behalf [^\.]+\.",),
    (r"on \$left.SignInActivityId == \$right.UniqueTokenIdentifier",)
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []

    def handle_data(self, data):
        if data.strip() and len(data) < 3000:
            self.lines.append(data.strip())


def verify():
    for url, patterns, digest in zip(URLS, PATTERNS, DIGEST, strict=True):
        doc = Text()
        request = Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
        with build_opener(NoRedirect()).open(request, timeout=20) as reply:
            raw = reply.read(2_500_001)
        if len(raw) > 2_500_000:
            raise ValueError(f"Oversize response from {url}")
        doc.feed(raw.decode("utf-8"))
        text = " ".join(" ".join(doc.lines).split())
        rows = []
        for pattern in patterns:
            values = set(re.findall(pattern, text))
            if len(values) != 1:
                raise ValueError(f"Missing or ambiguous source statement at {url}")
            val = values.pop()
            if "gap between" in val:
                val = " ".join(re.findall(r"\d+-minute|\d\d:\d\d", val))
            rows.append(val)
        if sha256("\n".join(rows).encode()).hexdigest() != digest:
            raise ValueError(f"Recheck article statements at {url}")


def seconds(start, stop):
    def stamp(t):
        return datetime.fromisoformat("2026-10-15T" + t + "+00:00")
    return int((stamp(stop) - stamp(start)).total_seconds())


def calculate():
    # Times as published. Intervals describe different tenants, not a single job.
    span = seconds("07:11", "08:47")
    quiet = seconds("07:26", "08:09")
    first = seconds("09:25:04", "12:35:50")
    second = seconds("13:54:39", "14:20:24")
    gap = seconds("12:35:50", "13:54:39")
    hull = seconds("09:25:04", "14:20:24")
    ok, failed = 6, 3
    if first + gap + second != hull or quiet != 43 * 60 or ok + failed != 9:
        raise ValueError("Check transcribed durations and operation counts")
    return {
        "todyl": {
            "span_minutes": span//60, "reported_gap_minutes": quiet//60,
            "gap_percent_of_span": round(100*quiet/span, 3),
            "tenants_without_active_subscription": 9,
            "confirmed_app_signins_in_this_group": 9,
            "subsequent_mail_or_file_reads_logged_in_this_group": 0,
        },
        "huntress_failed_access_windows": {
            "tenants_in_update_oct17": 16, "first_seconds": first,
            "second_seconds": second, "gap_seconds": gap, "hull_seconds": hull,
            "gap_percent_of_hull": round(100*gap/hull, 3),
        },
        "huntress_one_tenant_changes": {
            "succeeded": ok, "failed": failed,
            "constant_outcome_max_correct_percent": round(100*max(ok, failed)/(ok+failed), 3),
        },
        "matched_benign_and_incident_read_pairs_in_public_reports": 0,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Check four public reports in RAM")
    args = parser.parse_args()
    if args.verify:
        verify()
    print(json.dumps({"statements_verified": args.verify, **calculate()}, indent=2))
