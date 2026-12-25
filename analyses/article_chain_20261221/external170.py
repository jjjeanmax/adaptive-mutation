"""Only check the public report. Never retrieve links, logs or individual incidents."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

PIN = 'b1e3d1591d126c3418b1bd26530011a56c3fcd7e56817142384d5050d1ad7511'
OUT = Path(__file__).with_suffix('.json')


def examine(doc):
    notices = ' '.join(doc[65].get_text().split())
    matrix = ' '.join(doc[67].get_text().split())
    if not ('right to redact' in notices and 'most relevant incidents were restricted' in matrix
            and 'Monitoring system logs' in matrix and 'have direct access' in matrix
            and 'didn’t have direct access' in matrix.replace("'", "’")):
        raise ValueError('check access conditions manually')
    urls = {link['uri'] for page in doc for link in page.get_links() if link.get('uri')}
    paths = [urlsplit(url) for url in urls]
    web = [u for u in paths if u.scheme in ('https', 'http')]
    formats = ('.json','.csv','.parquet','.jsonl','.zip','.tsv','.gz','.ndjson','.xlsx')
    return dict(sha256=PIN, pages=len(doc), embedded_files=doc.embfile_count(),
                publication_limits_page=66, access_matrix_page=68,
                unique_uri=len(urls), web_hosts=Counter(u.hostname for u in web),
                links_with_data_extension=sum(u.path.lower().endswith(formats) for u in web),
                extensions=formats)


def report(path):
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PIN:
        raise ValueError('different version')
    import pymupdf
    with pymupdf.open(stream=raw,filetype='pdf') as doc:
        return json.dumps(examine(doc),ensure_ascii=False,sort_keys=True,indent=2)+'\n'


if __name__=='__main__':
    text = report(sys.argv[1])
    if sys.argv[2:]==['--write']:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    elif sys.argv[2:] or OUT.read_text('utf-8')!=text:
        raise ValueError('summary mismatch')
    print('matched',PIN)
