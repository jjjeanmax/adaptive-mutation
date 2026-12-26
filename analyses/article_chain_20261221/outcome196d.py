"""Second externally held set. Verify forecasts first, then open result streams."""
from concurrent.futures import ThreadPoolExecutor
import json
import sys
import transfer196 as tr
from outcome196 import summary,later
from collect196 import HERE,check,pack,digest,write,get,artifact

PINNED = '48d463c31c11d73488d9dce6cd1a664d35765be877bc6c4ebe0a8d4e2e2495be'


def verify():
    data = json.loads((HERE/'transfer196.json').read_bytes())
    raw = (HERE/'sealed196d.json').read_bytes()
    check(digest(raw)==PINNED and pack(tr.predict(data))==raw)
    return data,json.loads(raw)['groups']


def results():
    data,_ = verify()
    rows = [(r,data[g]['data']['build']) for g in tr.NEW for r in data[g]['data']['rows']]
    def read(entry):
        row,build = entry
        task = row['task']
        result = get(artifact(task,'test_info/summary.jsonl'),summary)
        result['subsequent'] = get(artifact(task,'logs/live_backing.log'),lambda f:later(f,row,build))
        return task,result
    with ThreadPoolExecutor(4) as pool:
        out = dict(pool.map(read,rows))
    check(len(out)==len(rows)==25)
    return dict(predictions=PINNED,rows=out)


if __name__=='__main__':
    write('outcome196d',results(),sys.argv[1:]==['--write'])
