"""Recompute published binary session metrics. No records or model inputs used."""
import argparse
from fractions import Fraction
from hashlib import sha256
from html.parser import HTMLParser
import json
from urllib.request import build_opener, HTTPRedirectHandler, Request

URL = "https://www.mdpi.com/2076-3417/16/16/7952"
MATRIX = (279057, 7143, 7306, 66494)  # Table 12. TN, FP, FN, TP.
DIGEST = (
    "3d3664035c6d158168bfe623d4b4c200906aa2251612838f6a5d0c77f7053cc8",
    "32ca8c25d2b1851206857b16434eb6e42ebcced94e9de3c5e58172220458f08b",
    "c3cf88c6673c5de95e3a5fdc1f17cf2df392b3f6741dc5f8b15f477aa56be0e2",
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []

    def handle_data(self, data):
        if data.strip():
            self.lines.append(data.strip())

    def checked_block(self, prefix, length, digest):
        matches = [i for i, t in enumerate(self.lines) if t.startswith(prefix)]
        if not matches or len({tuple(self.lines[i:i+length]) for i in matches}) != 1:
            raise ValueError(f"Missing or ambiguous source block {prefix}")
        block = self.lines[matches[0]:matches[0]+length]
        if sha256("\n".join(block).encode()).hexdigest() != digest:
            raise ValueError(f"Changed source block {prefix}")
        return block


def verify():
    doc = Text()
    request = Request(URL, headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        raw = response.read(2_500_001)
    if len(raw) > 2_500_000:
        raise ValueError("Unexpected article size")
    doc.feed(raw.decode("utf-8"))
    cells = doc.checked_block("Actual/Predicted", 16, DIGEST[0])
    doc.checked_block("Target FPR", 24, DIGEST[1])
    doc.checked_block("User-A anomaly score timeline. The first threshold", 1, DIGEST[2])
    if tuple(int(cells[i].replace(",", "")) for i in [5, 6, 9, 10]) != MATRIX:
        raise ValueError("Transcription mismatch")
    for marker in ("two analysts independently reviewed flagged sessions",
                   "each malicious session was linked to a confirmed reported incident",
                   "actual session counts from the 360,000-session Real",
                   "alert on day 5 of the 17-day window",
                   "during the current study are not publicly available"):
        if not any(marker in t for t in doc.lines if len(t) < 10_000):
            raise ValueError(f"Missing supporting statement {marker}")


def compute():
    tn, fp, fn, tp = MATRIX
    normal, malicious = tn+fp, fn+tp
    a, b = Fraction(tn, normal), Fraction(fn, malicious)
    cap, target = Fraction(1, 20), Fraction(4, 5)
    # A decision based on just the binary label. Among negative labels, assign
    # singleton normal with probability cap/b and otherwise abstain.
    if not (a > b > cap and 1-b > cap and 1-a <= cap and 1-b >= target):
        raise ValueError("The derived bound assumes the observed regime")
    metrics = {
        "specificity": a, "recall": 1-b, "fpr": 1-a, "fnr": b,
        "accuracy": Fraction(tn+tp, normal+malicious),
        "precision": Fraction(tp, tp+fp), "balanced_accuracy": (a+1-b)/2,
        "normal_correct_upper_at_5pct_malicious_exclusion": cap*a/b,
        "malicious_exclusion_lower_at_80pct_normal_correct": target*b/a,
        "keep_negative_probability_at_bound": cap/b,
    }
    return {
        "sessions": normal+malicious, "normal": normal, "malicious": malicious,
        "min_false_negatives_to_reconsider": fn-int(cap*malicious),
        "percent": {k: round(float(100*v), 6) for k, v in metrics.items()},
        "table20_malicious_recall_percent_at_target_fpr_percent": {
            "1": 82, "0.1": 56, "0.01": 32},
        "case_days": 17, "first_threshold_day": 5,
        "approx_transferred_percent_at_first_threshold": 23,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Check the published HTML in memory")
    args = parser.parse_args()
    if args.verify:
        verify()
    print(json.dumps({"source_verified": args.verify, **compute()}, indent=2))
