"""Anonymized timing and stage labels only. No raw incident text is stored or printed."""
import argparse
from datetime import datetime
from hashlib import sha256
from html.parser import HTMLParser
import re
from urllib.request import build_opener, HTTPRedirectHandler

URL = "https://1password.com/blog/security-incident-technical-analysis-nov-2026"
DIGEST = "710060de77c3e2aedae5cbc035dbe3bd1687f8474a781a8e3e664ece25468a7e"
LABELS = "Zero One Two Three Four Five Six Seven Eight Nine".split()
# Manual transcription. Row numbers count from the first non-header row.
ALL = [0,1,1,1,2,1,3,3,4,6,5,6,6,7,6,7,5,8,8,4,5,5,8,8,8,9,9,9,9]
STARTS = [2,3,4,5,6,7,8,9,10,11,12,13,14,15,17,19,20,21,23,24,25,29]
POINTS = [2,3,4,5,6,7,9,10,13,14,17,20,23,29]
CLOCK = {11:"13:40:50 to 13:55:41", 13:"13:46:49", 14:"13:46:50",
         15:"13:47:45 to 14:04:18", 16:"13:53", 18:"14:11",
         19:"14:17:10 to 14:32:59", 21:"14:19:13 to 14:23:28"}


def check(flag, description):
    if not flag:
        raise ValueError(description)


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []

    def handle_data(self, text):
        if text.strip():
            self.lines.append(text.strip())


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def verify():
    with build_opener(NoRedirect).open(URL, timeout=25) as f:
        blob = f.read(2_000_001)
    check(len(blob) <= 2_000_000, "size limit")
    table = re.search(r"(?s)<table[^>]*>.*?</table>", blob.decode())
    check(table, "timeline unavailable")
    doc = Text()
    doc.feed(table[0])
    check(sha256("\n".join(doc.lines).encode()).hexdigest() == DIGEST, "timeline changed")
    dates, stages = doc.lines[3::3], doc.lines[4::3]
    check([LABELS.index(s) for s in stages] == ALL, "stage labels")
    exact = [i for i, d in enumerate(dates, 1) if re.search(r"\d\d:\d\d:\d\d", d)]
    check(exact == STARTS, "second resolution")
    check([i for i in exact if " to " not in dates[i-1]] == POINTS, "single events")
    times = [datetime.strptime(dates[i-1].split(" to ")[0], "November %d, %H:%M:%S") for i in exact]
    check(all(a < b for a,b in zip(times,times[1:])), "order")
    check(all(dates[i-1] == "November 19, "+s for i,s in CLOCK.items()), "time transcription")


def best_non_decreasing(values):
    # Longest nondecreasing subsequence, with an explicit feasibility check.
    lengths = []
    for i, x in enumerate(values):
        lengths.append(1 + max((lengths[j] for j in range(i) if values[j] <= x), default=0))
    return max(lengths)


def stamp(s):
    t = [int(x) for x in s.split(":")]
    return 3600*t[0] + 60*t[1] + (t[2] if len(t) == 3 else 0)


def interval(i):
    a, _, b = CLOCK[i].partition(" to ")
    return stamp(a), stamp(b or a)


def overlap(i, j):
    a, b = interval(i)
    c, d = interval(j)
    return max(0, min(b, d)-max(a, c))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="compare with the publisher's timeline")
    if parser.parse_args().verify:
        verify()
        print("Verified 29 rows and timeline digest")
    for group, n in [(range(1,30),22), (STARTS,16), (POINTS,11)]:
        xs = [ALL[i-1] for i in group]
        best = best_non_decreasing(xs)
        check(best == n, "bound")
        print("monotone match", best, "/", len(xs))
    check((overlap(11,15),overlap(19,21)) == (476,255), "overlap")
    print("overlap seconds", overlap(11,15), overlap(19,21))
    # Compare minute labels at the stated precision. No implied seconds.
    print("production to first stored result, seconds", interval(14)[0] - interval(13)[0])
    print("first download to rollback, minutes", (stamp(CLOCK[18])-stamp(CLOCK[16]))//60)


if __name__ == "__main__":
    main()
