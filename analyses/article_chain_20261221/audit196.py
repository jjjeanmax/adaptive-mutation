"""Count every skipped test in each frozen prefix and verify all other fields."""
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import json

from collect196 import HERE,check,digest,get,artifact,write
from outcome196 import summary


def verify():
    rows = {}
    for name in ('outcome196','outcome196d'):
        rows.update(json.loads((HERE/(name+'.json')).read_bytes())['rows'])

    def count(k):
        ref = rows[k]
        if not ref.get('prefix_length'):
            return k,None
        raw = get(artifact(k,'test_info/summary.jsonl'),lambda f:f.read(ref['prefix_length']))
        check(digest(raw)==ref['prefix_sha256'])
        independent = sum(1 for line in raw.splitlines() if
                          (x:=json.loads(line)).get('action')=='test_end' and x.get('status')=='SKIP')
        check(summary(BytesIO(raw))=={k:v for k,v in ref.items() if k!='subsequent'})
        check(independent==ref['skipped_before'])
        return k,independent

    with ThreadPoolExecutor(4) as pool:
        result = dict(pool.map(count,rows))
    write('skipped196',result,False)


if __name__=='__main__':
    verify()
