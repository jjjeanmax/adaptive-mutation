"""Status-hidden phase estimates at each registration, fixed before scoring."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture445 import capture,c,commit,load,seal_digest,require
from phase_dispatch_context445 import Dispatch as Context, RULES, features


def validate(e):
    require(features((),c.operation(e))[0]==e['method'])


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    pins, blocks, info = capture(smoke,cls=Context,rules=RULES,validate=validate)
    if smoke:
        seal = None
    elif sys.argv[1]=='--collect':
        require(not (HERE/'results445b.json').exists())
        seal = commit(pins,info,'seal445b.json')
    else:
        seal = load('seal445b.json')
        require(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins))
        require(all(seal[k]==v for k,v in info.items()))
    from score445b import score
    doc = dict(seal=seal,**score(blocks,pins,smoke))
    if sys.argv[1]=='--collect':
        with (HERE/'results445b.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    if not smoke:
        require(load('results445b.json')==doc)
    print(info,doc['groups']['total']['method']['unresolved'])


if __name__=='__main__':
    main()
