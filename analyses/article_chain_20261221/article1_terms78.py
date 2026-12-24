"""Check Claude's series terminology list against an author-supplied PDF, in memory."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
import pymupdf

ROOT = Path(__file__).resolve().parents[2]
BASE = 'analyses/claude_validation/article1/'
REV = 'ef1fc85b365710eb39a2e8fa834b7a34492de880'


def document(rev, path):
    return subprocess.check_output(['git','--no-lazy-fetch','show',rev+':'+BASE+path],
                                   cwd=ROOT).decode().replace('\r\n','\n')


def check(pdf):
    listing = document(REV,'v018_series_terms.md')
    rows = [line.split('|')[1:4] for line in listing.splitlines() if re.match(r'^\| \d+ \|',line)]
    with pymupdf.open(pdf) as file:
        pages = [' '.join(p.get_text().split()) for p in file]
    if len(pages)!=46 or len(rows)!=43:
        raise ValueError('different document version')
    for pg, old, _ in rows:
        key = old.strip().removeprefix('«').removesuffix('»')
        text = pages[int(pg)-1]
        if text.count(key)!=1 or text.casefold().count(key.casefold())!=1:
            raise ValueError('not unique on page '+pg)
    path = 'evidence/main_51331828409/PAIRS120.md'
    old = document('68ec12ae004ba2913f9233d0a8a161d9ce67e9b9',path)
    new = document(REV,path)
    if new.count('n = 0')!=3 or new.replace('n = 0','0')!=old:
        raise ValueError('unexpected changes to 120-pair table')
    print('PDF SHA256',sha256(pdf.read_bytes()).hexdigest())
    print('Unique page locations',len(rows),'of',len(rows),'and exactly three display changes')


if __name__ == '__main__':
    check(Path(sys.argv[1]))
