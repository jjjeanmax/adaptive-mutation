"""Aggregate public citation overlap only. Source content is not a phase label."""
from collections import Counter
from datetime import date
from html.parser import HTMLParser
import json
from pathlib import Path
import sys
from urllib.parse import urlparse
from urllib.request import urlopen

sys.path.insert(0,str(Path(__file__).resolve().parent))
import air77


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs = set()

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.hrefs.add(dict(attrs).get('href'))


def screen(blob):
    selected = set(air77.screen(blob)['selected_ids'])
    rows = [r for r in json.loads(blob)['incidents'] if r['public_id'] in selected]
    gaps = [int((date.fromisoformat(r['date_disclosed'])-date.fromisoformat(r['date_occurred'])).days)
            for r in rows if len(r.get('date_occurred') or '')==10]
    refs = [url for r in rows for url in r['primary_sources']]
    print('cards / refs / urls / multi',len(rows),len(refs),len(set(refs)),
          sum(len(r['primary_sources'])>1 for r in rows))
    print('reporting date gaps in days',sorted(gaps))
    sources = {}
    counts = Counter()
    for r in rows:
        urls = set(r['primary_sources'])
        if len(urls)<2:
            continue
        direct = False
        for url in sorted(urls):
            site = urlparse(url)
            if site.scheme!='https' or site.hostname not in (
                    'incidentdatabase.ai','www.helpnetsecurity.com','thehackernews.com'):
                continue
            if url not in sources:
                parser = Links()
                with urlopen(url,timeout=20) as response:
                    parser.feed(response.read(8_000_000).decode('utf-8','replace'))
                sources[url] = parser.hrefs
            if sources[url] & (urls-{url}):
                direct = True
                counts[site.hostname] += 1
        counts['cards'] += int(direct)
    print('direct references in public HTML, pages can change',dict(counts))


if __name__ == '__main__':
    if len(sys.argv)>1:
        screen(Path(sys.argv[1]).read_bytes())
    else:
        with urlopen(air77.URL,timeout=30) as f:
            screen(f.read(48_000_000))
