"""Fetch only file identities of a proposed and recorded change for a post-hoc check."""
from hashlib import sha256

from versions import HERE, REPO, json, require, sleep, urlopen
from reviews import read, latest


def files(base,head):
    url = f'https://api.github.com/repos/{REPO}/compare/{base}...{head}?per_page=1'
    with urlopen(url,timeout=40) as f:
        v = json.load(f)
        print(f.headers.get('x-ratelimit-remaining'),flush=True)
    require(v['base_commit']['sha']==base,'base')
    delta = v['files']
    # Preserve path equality while omitting paths, code and other contributor data.
    def key(name):
        return sha256(name.encode('utf8')).hexdigest() if name else None
    return dict(base=base,head=head,common=v['merge_base_commit']['sha'],
                complete=len(delta)<300,changes=sorted([
                    [key(x['filename']),x['status'],key(x.get('previous_filename')),x.get('sha')]
                    for x in delta]))


def fetch():
    path = HERE/'effects.jsonl'
    existing = {v['pr'] for v in read('effects')} if path.exists() else set()
    reviews = {v['pr']:v['reviews'] for v in read('reviewed')}
    for row in json.loads((HERE/'parents.json').read_bytes()):
        n = row['pr']
        if n in existing:
            continue
        base, = row['parents']
        review, = latest([x for x in reviews[n] if x[0]<row['merged']])
        require(review[1]=='APPROVED','not approved')
        data = dict(pr=n,reviewed=files(base,review[2]))
        sleep(.8)
        data['merged'] = files(base,row['merge'])
        print(n,len(data['reviewed']['changes']),len(data['merged']['changes']),
              data['reviewed']['changes']==data['merged']['changes'],flush=True)
        with path.open('a',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,separators=(',',':'))+'\n')
        sleep(.8)


if __name__=='__main__':
    fetch()
