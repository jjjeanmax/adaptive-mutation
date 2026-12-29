"""Fresh, local-only reproduction with original frozen sources. Ignore new timing only."""
from pathlib import Path
import json
from tempfile import TemporaryDirectory
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture309 as c
import capture303
import score309 as s
import ranks309 as r
from verify309 import verify, read, check
from metadata302 import project


def run(root,name,fetch):
    verify(name)
    if fetch:
        for group in ('audit','transcripts'):
            capture303.sources(root/'v303',name+'_single_day',group)
        for part in ('reference','outcomes'):
            project(root/'data',name,part)
    for part in ('reference','outcomes'):
        p = root/'data'/(name+'-'+part+'.parquet')
        check(p.exists() and p.with_suffix('.sum').exists())
    with TemporaryDirectory(dir=root) as tmp:
        tmp = Path(tmp)
        # Keep projected data read-only. Only measurement files go to a new directory.
        c.file = lambda _,key: tmp/(key+'.jsonl')
        orig = c.pins()
        c.pins = lambda: orig
        c.HERE = tmp
        c.capture(root,name)
        def new(prefix):
            return json.loads((tmp/(prefix+'_'+name+'.json')).read_bytes())
        seal = new('seal309')
        released = read('seal309_'+name+'.json')
        if name!=c.NAMES[0]:
            seal['prediction'] = released['prediction']
        check(seal==released)
        s.score(root,name)
        rcheck = r.diagnosis(root,name)
        result = new('scores309')
        archived = read('scores309_'+name+'.json')
        for k in ('seal','timings_ns','outside_250ms'):
            result.pop(k)
            archived.pop(k)
        check(result==archived)
        rcheck['source'] = released_digest = read('scores309_'+name+'.json')['seal']
        check(rcheck==read('ranks309_'+name+'.json'))
        print('Reproduced aggregate counts, decisions, probabilities and rank limits',name,released_digest[:12])


if __name__=='__main__':
    check(sys.argv[2] in c.NAMES and sys.argv[3:] in ([],['--fetch']))
    run(Path(sys.argv[1]),sys.argv[2],sys.argv[3:]==['--fetch'])
