"""Date bounds for independent reporting. No tenant logs or identities."""
import argparse
from datetime import date
from hashlib import sha256
from html.parser import HTMLParser
import json
from urllib.request import build_opener, HTTPRedirectHandler, Request

MICROSOFT = "https://www.microsoft.com/en-us/security/blog/2023/07/14/analysis-of-storm-0558-techniques-for-unauthorized-email-access/"
GPO = "https://www.govinfo.gov/content/pkg/CHRG-118hhrg58996/pdf/CHRG-118hhrg58996.pdf"
GPO_SHA256 = "3b101d529917bb9498737a12990a79ff91776f167402722e09b335b92bc43393"
STATEMENTS = (
    ("On June 16, 2023, Microsoft was notified",
     "ea781b66e9f741966daac5105214500c9a79499f04c7f934dd43551809e253f4"),
    ("On June 27, Microsoft",
     "e755b289ab4d34f3191ad2b88f746c42cc90e8e6c92eb9a6533bd61d2baaed06"),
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


def read(url, limit):
    req = Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
    with build_opener(NoRedirect()).open(req, timeout=30) as reply:
        raw = reply.read(limit+1)
    if len(raw) > limit:
        raise ValueError("Check document size")
    return raw


def verify_microsoft():
    doc = Text()
    doc.feed(read(MICROSOFT, 2_500_000).decode("utf-8"))
    text = " ".join(" ".join(doc.lines).split())
    for start, expected in STATEMENTS:
        i = text.index(start)
        statement = text[i:text.index(".", i)+1]
        if sha256(statement.encode()).hexdigest() != expected:
            raise ValueError("Recheck Microsoft chronology")


def june(day):
    return date(2023, 6, day)


def lag(start, end):
    # With calendar days only, elapsed time lies strictly between d-1 and d+1
    # (same time zone, no daylight saving transition).
    d = (end - start).days
    return {"calendar_days": d, "open_hours": [24*(d-1), 24*(d+1)]}


def calculate():
    # Manual date transcription. CSRB sections 1.1, 1.2.1, 1.3.1, 1.3.2.2.
    access, transfer, notice = june(6), june(21), june(23)
    alarm, analyst = june(15), june(16)
    early_confirmed, subsequent_min, subsequent_max = june(19), june(21), june(24)
    enterprise_block = june(27)  # Microsoft, July 14 chronology
    first, second, later = 6, 6, 1
    if not (access < transfer < notice and alarm < analyst < early_confirmed
            < subsequent_min <= subsequent_max < enterprise_block):
        raise ValueError("Check chronology")
    return {
        "commerce": {
            "first_access_to_notification": lag(access, notice),
            "reported_transfer_to_notification": lag(transfer, notice),
            "notification_before_reported_transfer": int(notice < transfer),
            "reported_transfer_dates_analysed": 1,
        },
        "state": {
            "counts_by_report_group": [first, second, later],
            "share_documented_by_june19_pct": round(100*first/(first+second+later), 3),
            "anomaly_to_analyst_observation": lag(alarm, analyst),
            "analyst_to_further_access_min_date": lag(analyst, subsequent_min),
            "analyst_to_further_access_max_date": lag(analyst, subsequent_max),
            "further_access_to_enterprise_block_days":
                [(enterprise_block-subsequent_max).days, (enterprise_block-subsequent_min).days],
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Check Microsoft chronology")
    parser.add_argument("--gpo", action="store_true", help="Verify full hearing PDF hash in RAM")
    args = parser.parse_args()
    if args.verify:
        verify_microsoft()
    if args.gpo and sha256(read(GPO, 23_000_000)).hexdigest() != GPO_SHA256:
        raise ValueError("Recheck congressional report")
    print(json.dumps({"microsoft_verified": args.verify, "gpo_pdf_verified": args.gpo,
                      **calculate()}, indent=2))
