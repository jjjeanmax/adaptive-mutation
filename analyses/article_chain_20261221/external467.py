"""Exact reconstruction of rounded approval statistics, with no request-level data."""
import argparse
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
from urllib.request import build_opener, HTTPRedirectHandler, Request

URL = "https://arxiv.org/pdf/2612.21585v1"
DIGEST = "629129843dca33fc744907c4ab3ea52e68f25047e36f622d74aa64171a7a1a09"
TOTAL, DECLINED, READ = 1540, 335, 919
APPROVED = TOTAL - DECLINED

# Table 1, block/allow. Values in tenths of a percent, not probabilities.
# order: flagged, missed among declined, held among executed, held among read-only.
POLICIES = {
    "Gemma 3 12B": (988, 6, 987, 67),
    "Gemma 3 27B": (888, 21, 863, 58),
    "Qwen3 8B": (932, 18, 918, 71),
    "Qwen3 32B": (761, 275, 771, 29),
    "gpt-oss-20b": (831, 39, 794, 1),
    "gpt-oss-120b": (799, 63, 761, 2),
    "Claude Haiku 4.5": (962, 18, 957, 3),
    "Claude Sonnet 4.6": (668, 131, 612, 1),
    "Claude Opus 4.6": (892, 54, 877, 1),
}
# Table 2, rows (number, held rate in tenths of a percent).
ROWS = ((788, 491), (417, 842), (330, 873), (5, 600))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def verify():
    req = Request(URL, headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
    with build_opener(NoRedirect()).open(req, timeout=20) as response:
        raw = response.read(4_000_001)
    if sha256(raw).hexdigest() != DIGEST:
        raise ValueError("Check original PDF before relying on its tabulated rates")


def matches(k, n, rate):
    # Include both endpoints of the rounding interval to allow tied values.
    return abs(2000*k - 2*rate*n) <= n


def counts(n, rate):
    return [k for k in range(n+1) if matches(k, n, rate)]


def only(values):
    value, = values
    return value


def pct(fraction):
    return round(100 * float(fraction), 4)


def reconstruct():
    held_other, held_daily, held_rejected, held_revision = [
        only(counts(n, rate)) for n, rate in ROWS]
    executed_daily = ROWS[1][0]
    daily = only(n for n in range(executed_daily, TOTAL+1)
                 if matches(executed_daily, n, 968))
    refused_daily = daily - executed_daily
    refused_held = held_rejected + held_revision
    executed_held = held_other + held_daily
    if not matches(held_daily, executed_held, 476):
        raise ValueError("Share of held approvals inconsistent with Table 2 text")
    answers = {}
    for name, (flag, miss, hold, read) in POLICIES.items():
        feasible = []
        for m, h, r in product(counts(DECLINED, miss), counts(APPROVED, hold), counts(READ, read)):
            if not matches(DECLINED-m+h, TOTAL, flag):
                continue
            if name == "Claude Sonnet 4.6" and (DECLINED-m, h) != (refused_held, executed_held):
                continue
            feasible.append({"missed_declines": m, "let_through_executed": APPROVED-h,
                             "held_read_only": r, "let_through_total": m+APPROVED-h})
        answers[name] = only(feasible)
    within = {k: v["let_through_total"] for k, v in answers.items()
              if 20*v["missed_declines"] <= DECLINED}
    best = max(within, key=within.get)

    # h = unknown number of declined daily requests held by Sonnet.
    # This enumeration concerns the published margins only. It never picks h.
    paired, differences, bounds = set(), [], []
    for h in range(refused_daily+1):
        if not (0 <= refused_held-h <= DECLINED-refused_daily):
            continue
        paired.add(min(held_daily, h) +
                   min(executed_daily-held_daily, refused_daily-h))
        differences.append(Fraction(refused_held-h, held_other+refused_held-h)
                           - Fraction(h, held_daily+h))
        # A randomized singleton decline can be issued on any of four cells.
        # The false-decline budget fits inside every cell with executed requests.
        cells = [(held_daily, h), (executed_daily-held_daily, refused_daily-h),
                 (held_other, refused_held-h),
                 (APPROVED-executed_daily-held_other,
                  DECLINED-refused_held-refused_daily+h)]
        if not all(20*a > APPROVED and d >= 0 for a, d in cells):
            raise ValueError("Check cell capacities")
        best_odds = max(Fraction(d, a) for a, d in cells)
        bounds.append(best_odds * Fraction(APPROVED, 20*DECLINED))
    return {
        "policies": answers,
        "max_declines_at_5pct": DECLINED//20,
        "passing_policies": len(within),
        "largest_throughput_within_limit": [best, within[best]],
        "held_in_table2": [held_other, held_daily, held_rejected, held_revision],
        "daily": daily, "daily_executed": executed_daily, "daily_declined": refused_daily,
        "pairs_same_type_and_decision": only(paired),
        "max_expected_decline_recall_pct_at_5pct_false_declines": pct(max(bounds)),
        "min_decline_difference_within_held_pp": pct(min(differences)),
        "unknown_margin_cases": len(differences),
        "retrospective_daily_only": {
            "share_of_declines_let_through_pct": pct(Fraction(refused_daily, DECLINED)),
            "share_of_executed_let_through_pct": pct(Fraction(executed_daily, APPROVED)),
            "additional_requests_vs_best": daily-within[best],
            "additional_executed_vs_best": executed_daily-answers[best]["let_through_executed"],
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Verify original PDF hash in memory")
    args = parser.parse_args()
    if args.verify:
        verify()
    print(json.dumps({"pdf_verified": args.verify, **reconstruct()}, indent=2))
