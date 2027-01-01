"""Check source excerpts in RAM and recalculate intervals from the published Sophos figure."""
import argparse
from collections import Counter
from hashlib import sha256
from html.parser import HTMLParser
import json
from urllib.request import build_opener, HTTPRedirectHandler, Request

ACRONIS = "https://www.acronis.com/en/tru/posts/bossai-inside-the-ai-attack-mesh-that-targeted-taiwans-emergency-services/"
FIGURE = "https://images.contentstack.io/v3/assets/blt38f1f401b66100ad/blt58715983ec105d42/6b2567f56b21b65cb6404167/NemesIISintruder2612fig5.png"
INDEX = "https://7ai.com/research/ai-attack-tracker"


def check(ok, label):
    if not ok:
        raise ValueError(f"Unexpected result for {label}")


class Fixed(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def read(url):
    request = Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
    with build_opener(Fixed).open(request, timeout=20) as f:
        blob = f.read(2_500_001)
    check(len(blob) <= 2_500_000, "size")
    return blob


class Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []

    def handle_data(self, data):
        if 0 < len(data.strip()) < 1500:
            self.lines.append(data.strip())


def acronis():
    page = Text()
    page.feed(read(ACRONIS).decode())
    wanted = ["Novelly, the attacker built", "In the 12 days", "Thailand's targeting", "Three more countries"]
    selected = []
    for prefix in wanted:
        line, = [s for s in page.lines if s.startswith(prefix)]
        selected.append(line)
    expected = [
        "f357364ac56cba00e5ada41144c24ccffb0f14a003cbbf0f63c9e2ee2b1fa0d5",
        "c8429cba0655e09614213327d8396c04b0461161a4d30511d43b8bb0fd858ad9",
        "9fa5561eef327d3089841eeb21d40bcb2366228c5e26fa3854fc838390d75853",
        "82ad6b5e9e5cc8e855e09693aeec11b2bf326d98d0660d2a5e5e9db3bfa8dd6f",
    ]
    check([sha256(s.encode()).hexdigest() for s in selected] == expected, "Acronis source paragraphs")
    agents, days, targets, queue = selected
    check("12 AI agents" in agents and "12 days" in days, "observation")
    check("489 potential targets" in targets and "45 institutions" in targets, "scope")
    check("three universities" in targets and "Two more universities" in targets
          and "without confirmed data extraction" in targets, "outcome evidence")
    check("student-data exfiltration was attempted" in targets, "object-specific outcome")
    check("Fifty-seven URLs" in queue and "zero action logs" in queue and "template error" in queue, "queue")
    print("Acronis confirmed extraction / unconfirmed / total in subgroup", 3, 2, 3 + 2)
    print("Acronis queued URLs / recorded action logs", 57, 0)


def sophos():
    check(sha256(read(FIGURE)).hexdigest() ==
          "49bd7e926009b2e3e3d4c41fe9226e1332acfae79a45efd2b67a3aae0f16071c", "Sophos figure 5")
    # Manual transcription, UTC. Agent pickup is from the text, not an OCR reading.
    alert, pickup, access, intervention = [60*h + m for h, m in ((10,47), (10,49), (11,12), (11,22))]
    print("Sophos minutes from alert to pickup, pickup to access, access to isolation, total",
          pickup-alert, access-pickup, intervention-access, intervention-alert)
    print("Sophos agent duration, seconds", 33 * 60 + 24)


def index():
    # The catalogue changes. Never execute embedded scripts or follow links.
    txt = read(INDEX).decode()
    rows, _ = json.JSONDecoder().raw_decode(txt.split("const DATA = ", 1)[1])
    blob = json.dumps(rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    digest = sha256(blob).hexdigest()
    group = [r for r in rows if r["ai_role"] == "End-to-end agentic operation"]
    co = [r for r in group if r["evidence"] == "Confirmed"]
    print("7AI snapshot", digest, len(rows), len(group), dict(Counter(r["evidence"] for r in group)))
    print("7AI distinct disclosure dates / non-null hours_to_exploit", len({r["date"] for r in co}),
          sum(r["hours_to_exploit"] is not None for r in co))
    check(digest == "d1642dc68310c733baf45fc4e700d05755c2bc3dd72fc7e14e21b8852a9af357", "7AI snapshot")
    check(any(r["id"] == "AIA-080" and r["sources"][0]["url"] == ACRONIS for r in co), "AIA-080")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", action="store_true", help="also check mutable 7AI snapshot")
    args = parser.parse_args()
    acronis()
    sophos()
    if args.index:
        index()
