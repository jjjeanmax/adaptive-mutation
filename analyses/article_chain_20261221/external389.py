"""Aggregate public index metadata only. Never fetch patches or send any mail."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urljoin, urlsplit
from urllib.request import urlopen
import re
from xml.etree import ElementTree as ET

BASE = "https://lore.proxmox.com/pve-devel/"
INDEX = BASE + "?t=20261025121500"
OPENED = "2026-10-24T09:50:00Z"  # GitHub API issue 56693, see EXTERNAL389.md


def download(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc != "lore.proxmox.com" or
            not parsed.path.startswith("/pve-devel/")):
        raise ValueError("unexpected archive link")
    with urlopen(url, timeout=40) as f:
        data = f.read(1000001)
    if len(data) > 1000000:
        raise ValueError("unexpected response size")
    return data


def series(link):
    feed = ET.fromstring(download(urljoin(BASE, link + "/t.atom")))
    times = []
    for item in feed.findall("{*}entry"):
        title = item.findtext("{*}title") or ""
        date = item.findtext("{*}updated") or ""
        if (date.startswith("2026-10-24") and title.startswith("[PATCH pve-kernel ")
                and ("8027" in title or "correctly compare namespaced ABI exports" in title)):
            times.append(date)
    return sorted(times)


def main():
    html = download(INDEX).decode()
    pattern = r'href="([^"/]+)/T/#[^"]*">\[PATCH pve-kernel ((?:v[234] )?(?:RESEND )?[012]/2)\] ([^<]+)'
    rows = [(key, tag) for key,tag,title in re.findall(pattern,html)
            if "8027" in title or "correctly compare namespaced ABI exports" in title]
    heads = sorted((tag,key) for key,tag in rows if tag.endswith("0/2"))
    if len(rows) != 11 or len(heads) != 4:
        raise ValueError(("changed index", len(rows), len(heads)))
    with ThreadPoolExecutor(max_workers=2) as pool:
        groups = list(pool.map(series, [key for tag,key in heads]))
    print("per version", [len(seq) for seq in groups])
    if not all(groups):
        raise ValueError("incomplete feed")
    end = max(max(seq) for seq in groups)
    seconds = (datetime.fromisoformat(OPENED)-datetime.fromisoformat(end)).total_seconds()
    print("index records", len(rows), "last updated", end, "until report", seconds)


if __name__ == "__main__":
    main()
