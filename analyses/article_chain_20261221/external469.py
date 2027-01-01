"""Verify minute offsets from two public incident reports. No CI or repository access."""

import argparse
import hashlib
from html.parser import HTMLParser
import json
import re
from urllib.request import HTTPRedirectHandler, Request, build_opener


STEP = "https://www.stepsecurity.io/blog/projectdiscovery-ci-credential-exposure-ongoing"
SAFE = "https://safedep.io/blog/projectdiscovery-supply-chain-attack-nuclei-templates"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Prose(HTMLParser):
    def __init__(self):
        super().__init__()
        self.lines = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "pre", "svg", "noscript"}:
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style", "pre", "svg", "noscript"}:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip and data.strip():
            self.lines.append(data.strip())


def read_report(url):
    request = Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; Lab02/1; research)"})
    with build_opener(NoRedirect()).open(request, timeout=15) as response:
        if response.geturl() != url or response.info().get_content_type() != "text/html":
            raise ValueError("Unexpected report source")
        data = response.read(2_000_001)
    if len(data) > 2_000_000:
        raise ValueError("Report exceeds the size limit")
    parser = Prose()
    parser.feed(data.decode("utf-8"))
    parser.close()
    return " ".join(" ".join(parser.lines).split()).replace("\u2019", "'")


# Verify each quoted clock entry against its own event, never just a time string.
def read_times(source, rules):
    clock = r"((?:[01]\d|2[0-3]):[0-5]\d)"
    extracted = []
    digest = hashlib.sha256()
    for template in rules:
        matches = list(re.finditer(template.replace("@T", clock), source))
        if len(matches) != 1:
            raise ValueError(f"Unmatched or repeated report field {len(extracted)}")
        event = matches[0]
        digest.update((event[0] + "\n").encode())
        for stamp in event.groups():
            hour, minute = map(int, stamp.split(":"))
            extracted.append(hour * 60 + minute)
    return extracted, digest.hexdigest()


def verify():
    step, h_step = read_times(read_report(STEP), [
        r"1 January 2027, UTC\) Time Event",
        r"@T First push to projectdiscovery/actions v1",
        r"@T StepSecurity's AI analyst flags the activity",
        r"@T actions v1 is reset to its clean commit",
        r"@T First new commit on nuclei-action v3",
        r"@T v3 is changed to write secrets to job logs",
        r"@T StepSecurity starts blocking nuclei-action",
        r"@T nuclei-action v3 is restored",
        r"projectdiscovery/nuclei-action@v3 @T to @T Changed to write secrets to job logs from @T",
        r"response from ProjectDiscovery at @T UTC",
        r"went beyond the intended scope",
    ])
    safe, h_safe = read_times(read_report(SAFE), [
        r"on 1 January 2027\. Time Event",
        r"@T to @T actions: secrets printed in logs",
        r"@T nuclei-action: branch v3 changed",
        r"@T SafeDep Threat Intel opened nuclei-action issue #126",
        r"@T nuclei-action: secrets printed in logs",
        r"The reset happened between @T and @T\.",
        r"Time Event @T SafeDep Threat Intel raised an internal alert",
        r"@T ProjectDiscovery said on X .{0,55}that the activity was its own red team",
        r"some of its agents went out of scope\. SafeDep Threat Intel has not verified that statement\.",
    ])
    if (h_step, h_safe) != (
        "86afc7c822503699d88fa627519e5176f29e47cf825148369e131abbf8b7b02e",
        "b628805c1d200bd6ba7b885cfe24aedd3543d6cd94bdd0d7403a4013af641bd7",
    ):
        raise ValueError("Source evidence changed. Review before reuse.")
    (first, alert, end, second, change, block, restored, start_table,
     end_table, change_table, response) = step
    (first2, end2, second2, warning, change2, low, high, safe_alert, public) = safe
    if ((first, end, second, change) != (first2, end2, second2, change2)
            or (start_table, change_table) != (second, change)
            or not first < alert < safe_alert < end < second < warning < change < block
            or not block < low <= min(restored, end_table) <= max(restored, end_table) <= high
            or not high < public <= response):
        raise ValueError("Inconsistent event order")
    return {
        "UTC_day": "2027-01-01",
        "unit": "difference_of_minute_labels",
        "A_window": end - first,
        "A_to_org_alert": alert - first,
        "A_end_to_B_first_change": second - end,
        "B_first_change_to_public_report": warning - second,
        "B_public_report_to_later_change": change - warning,
        "B_later_change_to_block": block - change,
        "B_public_report_to_block": block - warning,
        "B_block_to_restoration_bracket": [low - block, high - block],
        "B_block_to_restoration_timeline": restored - block,
        "B_block_to_affected_window_end_table": end_table - block,
        "B_restoration_to_owner_public_statement_bracket": [public - high, public - low],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", required=True)
    parser.parse_args()
    print(json.dumps(verify(), indent=2))
