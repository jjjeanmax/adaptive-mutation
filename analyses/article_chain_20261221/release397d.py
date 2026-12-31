"""Only JSON metadata of public releases. Never download package files or execute them."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from urllib.request import build_opener, Request, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
import json
class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self,*a):
        return None
def fetch(url):
    try:
        with build_opener(RejectRedirect()).open(Request(url,headers={'Accept':'application/json','User-Agent':'Academic-release-metadata-research'}),timeout=14) as r:
            if r.status != 200:
                return r.status, None
            b = r.read(2_000_001)
            if len(b)>2_000_000:
                return 'limit', None
            return 200,json.loads(b)
    except HTTPError as e:
        return e.code,None
    except (TimeoutError,URLError,ValueError,OSError) as exc:
        return type(exc).__name__,None

HERE = Path(__file__).resolve().parent
SLSA = 'https://slsa.dev/provenance/v1'
JOB = 'https://api.github.com/repos/bitwarden/clients/releases/tags/cli-v'
NPM = 'https://registry.npmjs.org/@bitwarden%2fcli/'
ATTEST = 'https://registry.npmjs.org/-/npm/v1/attestations/@bitwarden%2fcli@'
# Transcription of the three registry timestamps in the public report.
TIMES = {'2026.3.0':'2026-04-02T17:27:31.694Z',
         '2026.4.0':'2026-04-22T21:22:59.021Z',
         '2026.4.1':'2026-04-23T15:54:37.374Z'}
DELAYS = (0,1,30,60,300)


def inspect(version):
    git, release = fetch(JOB+version)
    dist, meta = fetch(NPM+version)
    record = dict(github=git,npm=dist,attestation=None,posted=None,
                  integrated=[],advertised=None)
    if release is not None:
        if (release['tag_name'] != 'cli-v'+version or release['draft'] or
                release['html_url'] != 'https://github.com/bitwarden/clients/releases/tag/cli-v'+version):
            raise ValueError('release mismatch')
        record['posted'] = release.get('published_at')
    if meta is not None:
        if meta['name']!='@bitwarden/cli' or meta['version']!=version:
            raise ValueError('metadata mismatch')
        a = meta.get('dist',{}).get('attestations',{})
        record['advertised'] = bool(a.get('provenance',{}).get('predicateType') == SLSA)
        if record['advertised'] and a.get('url') == ATTEST+version:
            record['attestation'], proof = fetch(ATTEST+version)
            if proof is not None:
                for entry in proof['attestations']:
                    if entry.get('predicateType') != SLSA:
                        continue
                    for row in entry['bundle']['verificationMaterial']['tlogEntries']:
                        stamp = datetime.fromtimestamp(int(row['integratedTime']), timezone.utc)
                        record['integrated'].append(stamp.isoformat().replace('+00:00','Z'))
    return record


def evaluate(latest):
    if set(latest)!=set(TIMES):
        raise ValueError('versions')
    result = {}
    for ver, instant in TIMES.items():
        end = datetime.fromisoformat(instant)
        m = latest[ver]
        sources = {'github': m['posted'],
                   'build_log':min(m['integrated'],default=None)}
        spans = {}
        for name, value in sources.items():
            if value is None:
                spans[name] = None
                continue
            t = datetime.fromisoformat(value)
            if t.microsecond or t.utcoffset()!=timedelta():
                raise ValueError('timestamp precision')
            lead = (end-t)//timedelta(milliseconds=1)
            spans[name] = dict(lead_ms=[lead-1000,lead],
                               strict_model_s=[d for d in DELAYS if lead-1000>1000*d])
        result[ver] = spans
    return result


if __name__ == '__main__':
    path = HERE/'results397d.json'
    if sys.argv[1:] == ['--fetch']:
        if path.exists():
            raise FileExistsError(path)
        observations = {v:inspect(v) for v in TIMES}
        data = dict(registry=TIMES, observations=observations, comparison=evaluate(observations))
        with path.open('x',encoding='utf8',newline='\n') as out:
            json.dump(data, out, sort_keys=True, indent=2)
            out.write('\n')
    elif not sys.argv[1:]:
        data = json.loads(path.read_text('utf8'))
        if data['registry'] != TIMES or data['comparison'] != evaluate(data['observations']):
            raise ValueError('changed results')
    else:
        raise ValueError('command')
    print(data['observations'], data['comparison'])
