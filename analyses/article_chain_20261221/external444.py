"""Read three public regulator decisions in memory, retain aggregates only.

The appeal's six requests and time window are transcribed from N2021/5263,
section 4.4. The program does not infer a verdict from the time or the actor.
"""
import argparse
from collections import Counter
import html
import json
from pathlib import Path
import re
from urllib.request import urlopen


BASE = "https://www.helsetilsynet.no/tilsyn/tilsynssaker/"
EXPERT = ("2020/lege-brukte-tilgangen-til-pasientjournalen-som-ansatt-til-aa-se-"
          "opplysninger-i-forbindelse-med-privat-oppdrag-som-sakkyndig-fikk-advarsel/")
REOPEN = "2021/sykepleier-paa-legevakt-gjorde-oppslag-i-pasientjournal-uten-grunn/"
SHARED = ("2020/lot-en-annen-lese-i-pasientjournalen-til-en-nyansatt-"
          "helsesekretaer-broet-taushetsplikten/")


def times(path, required):
    with urlopen(BASE + path, timeout=20) as res:
        if res.url != BASE + path:
            raise ValueError("Unexpected source")
        body = res.read().decode("utf-8")
    page = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", body)).split())
    if not all(word in page for word in required):
        raise ValueError("Source changed, check decision before reuse")
    return [int(h) * 60 + int(m) for h, m in re.findall(r"(?i)kl\.\s*(\d{2})\.(\d{2})", page)]


def measure():
    reads = times(EXPERT, ["oppslag i 12 journaldokumenter", "i forbindelse med ditt oppdrag som sakkyndig"])
    pairs = times(REOPEN, ["to ganger den", "Oppslagene har ikke"])
    shared = times(SHARED, ["det var XXXX som gjorde oppslaget", "du som var innlogget"])
    if len(reads) != 12 or sorted(reads) != reads or len(pairs) != 4 or shared:
        raise ValueError("Unexpected timestamp count or order")
    grouped = Counter(reads)
    open1, close1, open2, close2 = pairs
    # Manually checked in the published appeal. No individual row timestamps.
    other_reads = 6
    other_window = (15 * 60 + 52) - (15 * 60 + 20)
    return {
        "expert_episode": {
            "reads": len(reads), "span_min_displayed": reads[-1] - reads[0],
            "minute_groups": len(grouped),
            "reads_sharing_minute": sum(n for n in grouped.values() if n > 1),
            "maximum_per_minute": max(grouped.values()),
            "missed_if_one_per_minute": len(reads) - len(grouped),
        },
        "reopened_episode": {
            "open_close_pairs": len(pairs) // 2,
            "same_minute_pairs": sum(a == b for a, b in zip(pairs[::2], pairs[1::2])),
            "displayed_gap_min": open2 - close1,
            "reopen_after_close": open1 <= close1 < open2 <= close2,
        },
        "different_actor_episode": {"published_numeric_times": len(shared)},
        "appeal_transcribed": {"group_reads": other_reads, "window_min": other_window},
        "two_outside_role_cases": {
            "case_count": 2, "read_count": len(reads) + other_reads,
            "revised_case_count": 1, "reads_in_revised_case": other_reads,
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Repeat the online aggregate comparison.")
    args = parser.parse_args()
    measured = measure()
    if args.verify:
        if measured != json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8")):
            raise SystemExit("external444 data changed")
        print("external444 OK")
    else:
        print(json.dumps(measured, indent=2))
