"""Verify aggregate coverage on Biblio-US17. Never request URIs or event logs."""
from fractions import Fraction
from html import unescape
from itertools import product
from pathlib import Path
import json
import re
import sys
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
PAGE = "https://dtstc.ugr.es/neus-cslab/recursos/ds-biblio/"
PAPER = "https://doi.org/10.1186/s42400-024-00336-3"
# Transcribed from the paper, Known attacks detection (S1), Inspection
# (S2), Vocabulary inspection (S3). These inputs are NOT from event logs.
PUBLISHED = {"alarmed": 283165, "confirmed_s2": 273943, "added_s3": 74422}
SUMMARY = {
    "RAW": 47402907, "CLEAN": 42473128, "Ataques": 327906,
    "LVL1": [327906, 1148], "LVL2": [10634, 617],
    "LVL3": [5515, 3442], "LVL4": [4310, 0],
    "all_attack_labels": [348365, 5207], "FP": [9222, 8184]
}


def check(condition):
    if not condition:
        raise ValueError("published counts, units or table structure changed")


def published_tables():
    with urlopen(PAGE, timeout=30) as f:
        html = f.read(1024 * 1024).decode("utf-8")
    out = {}
    for table in re.findall(r"<table\b[^>]*>(.*?)</table>", html, re.S):
        rows = []
        for row in re.findall(r"<tr\b[^>]*>(.*?)</tr>", table, re.S):
            cells = re.findall(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", row, re.S)
            rows.append([unescape(re.sub(r"<[^>]*>", "", x)).strip() for x in cells])
        def number(x):
            return int("".join(x.split()))
        if rows and rows[0] == ["", "Clase", "RAW", "CR<300"]:
            for row, name in zip(rows[1:7], ["LVL1", "LVL2", "LVL3", "LVL4", "TOTAL", "FP"],
                                 strict=True):
                check(row[-3] == name)
                key = "all_attack_labels" if name == "TOTAL" else name
                check(key not in out)
                out[key] = [number(x) for x in row[-2:]]
        if len(rows) > 1 and rows[1] and rows[1][0] == "RAW":
            for row in rows[1:]:
                if row[0] in ("RAW", "CLEAN", "Ataques"):
                    check(row[0] not in out)
                    out[row[0]] = number(row[1])
    check(out == SUMMARY)
    return out


def ratio(a, b):
    return round(a / b, 10)


def analyze(tables):
    a = PUBLISHED["alarmed"]
    p = PUBLISHED["confirmed_s2"]
    n, n_low = tables["FP"]
    n_high = n - n_low
    check(a == p + n and 0 < n_high < n_low)
    check(p + PUBLISHED["added_s3"] == tables["all_attack_labels"][0])
    check(tables["Ataques"] == tables["LVL1"][0])
    check([sum(tables["LVL"+str(i)][j] for i in range(1, 5))
           for j in (0, 1)] == tables["all_attack_labels"])
    # The paper does not tabulate S2 positives by response. All S2
    # positives are LVL1 or LVL2. Work over all possible splits.
    upper = tables["LVL1"][1] + tables["LVL2"][1]
    check(upper < p and upper * n_high < (p - upper) * n_low)
    deterministic = 0
    best_fraction = Fraction()
    for pos_low in range(upper+1):
        for low, high in product((0, 1), repeat=2):
            errors = n_low * low + n_high * high
            if 20 * errors <= n:
                deterministic = max(deterministic, low * pos_low + high * (p - pos_low))
        # Fractional bound. The high bin has greater positives per error
        # at every feasible split, and errors already exceed budget there.
        best_fraction = max(best_fraction, Fraction(n * (p - pos_low), 20 * n_high * p))
    check(best_fraction == Fraction(n, 20 * n_high) < Fraction(4, 5))
    check(deterministic == 0)
    return {
        "source": PAGE, "paper": PAPER, "paper_manual_transcription": PUBLISHED,
        "public_tables": tables,
        "s2": {
            "reviewed_share_of_raw": ratio(a, tables["RAW"]),
            "reviewed_confirmed_share": ratio(p, a),
            "rejected_alert_share": ratio(n, a),
            "rejected_below_300": n_low,
            "rejected_rest": n_high,
            "unreported_confirmed_below_300_range": [0, upper],
            "confirmed_rest_range": [p - upper, p],
        },
        "only_an_alert_bit_in_reviewed_subset": {
            "max_expected_confirmed_recall_at_5pct_rejected_error": 0.05
        },
        "only_alert_bit_and_post_response_bin_in_reviewed_subset": {
            "max_integer_rejected_errors": n // 20,
            "min_error_if_any_bin_flagged": ratio(min(n_low, n_high), n),
            "max_true_deterministic_at_5pct_rejected_error": deterministic,
            "upper_expected_recall_at_5pct_rejected_error": str(best_fraction),
            "upper_expected_recall_decimal": round(float(best_fraction), 10),
            "min_expected_rejected_error_at_80pct_recall": ratio(4 * n_high, 5 * n),
        },
        "individual_times_available": False,
        "paired_request_logs_accessed": False
    }


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--verify"]))
    result = analyze(published_tables() if sys.argv[1:] else SUMMARY)
    path = HERE / "external455.json"
    if path.exists():
        check(json.loads(path.read_text(encoding="utf-8")) == result)
    else:
        check(sys.argv[1:] == ["--verify"])
        with path.open("x", encoding="utf-8", newline="\n") as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write("\n")
    print(json.dumps(result["only_alert_bit_and_post_response_bin_in_reviewed_subset"]))
