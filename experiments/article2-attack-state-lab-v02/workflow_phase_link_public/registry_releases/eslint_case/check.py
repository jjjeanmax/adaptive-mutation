"""Verify publication times and the retrospective ESLint release annotations."""

import argparse
from datetime import datetime
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.request import Request, urlopen

from ..audit import check, read_metadata


PACKAGE = "eslint-scope"
REGISTRY = "https://registry.npmjs.org/" + PACKAGE
REPORT = "https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/"
TAG = "https://github.com/eslint/eslint-scope/releases/tag/v3.7.1"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text = []
        self.links = set()

    def handle_data(self, data):
        self.text.append(data)

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.add(dict(attrs).get("href", ""))


def read_page(url):
    request = Request(url, headers={"User-Agent": "public-release-metadata-audit"})
    with urlopen(request, timeout=30) as reply:
        check(reply.geturl() == url, "official source location has changed")
        data = reply.read(1_000_001)
    check(len(data) <= 1_000_000, "unexpected size of source page")
    page = Page()
    page.feed(data.decode("utf-8"))
    page.close()
    return page


def collect(registry, report, tag):
    check(registry["name"] == PACKAGE, "unexpected registry package")
    text = " ".join("".join(report.text).split())
    actor = re.search(r"(2018-07-12 \d\d:\d\d) UTC: The attacker published eslint-scope@(3\.7\.2),", text)
    team = re.search(r"(2018-07-12 \d\d:\d\d) UTC: The ESLint team published eslint-scope@(3\.7\.3) "
                     r"with the code from eslint-scope@(3\.7\.1)\b", text)
    check(actor and team, "ESLint report no longer has the reviewed event-specific attributions")
    times = registry["time"]
    for stated_minute, version in (actor.groups(), team.groups()[:2]):
        check(times[version].endswith("Z") and times[version][:16] == stated_minute.replace(" ", "T"),
              "registry and incident report disagree on publication minute")
    ordinary = team.group(3)
    prior = registry["versions"][ordinary]
    head = prior["gitHead"]
    check(prior["name"] == PACKAGE and prior["version"] == ordinary
          and re.fullmatch(r"[a-f0-9]{40}", head), "prior release lacks registry provenance")
    check("/eslint/eslint-scope/commit/" + head in tag.links,
          "project's named prior release does not link to the npm revision")
    check(times[ordinary].endswith("Z") and datetime.fromisoformat(times[ordinary][:-1]) <
          datetime.fromisoformat(times[actor.group(2)][:-1]), "control does not precede the incident")
    return {
        "package": PACKAGE,
        "observed_operation": "publish_package_version",
        "reference_join_key": ["npm_package", "version"],
        "incident_groups": 1,
        "incident_pair": {
            "compromised_release": actor.group(2),
            "compromised_published_utc": times[actor.group(2)],
            "remediation_release": team.group(2),
            "remediation_published_utc": times[team.group(2)],
        },
        "preincident_control": {
            "version": ordinary,
            "published_utc": times[ordinary],
            "project_tag": "v" + ordinary,
            "tag_matches_registry_githead": head,
            "team_report_identifies_as_source_for_remediation": True,
        },
        "reference_available_at_each_prediction": None,
        "independently_labelled_session_task_phase_intervals": 0,
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify", action="store_true", help="compare selected facts with the frozen extract")
    args = cli.parse_args()
    result = collect(read_metadata(REGISTRY), read_page(REPORT), read_page(TAG))
    if args.verify:
        frozen = Path(__file__).with_name("result.json")
        check(result == json.loads(frozen.read_bytes()), "published facts differ from extract")
    print(json.dumps(result, indent=2))
