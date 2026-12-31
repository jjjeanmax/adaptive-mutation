"""New paired runs for the frozen compatible history and filter, as in 426."""
from pathlib import Path
import json
import random
import sys
from itertools import product
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture426 as base
from capture426 import digest, require, commit, fit, train
from burst426d import fit_gate
from phase_service_recovery426 import Repair
from phase_compatible_completion426 import Compatible, Guarded


class Bank:
    def __init__(self,source,table,models,partial):
        self.i=0
        self.model,self.rule=partial
        self.params=(source,table)

    def begin(self):
        self.rank=0
        self.before=False
        self.cursors=[(Repair(*self.params),self.model.cursor(),
                       self.model.cursor(),Guarded(self.model,self.rule),
                       Guarded(self.model,self.rule)) for _ in range(2)]

    def issue(self,op,witness,actual,delayed):
        self.skip=self.i%16==9
        if self.skip:
            return ((None,)*5,)*2
        a=actual if self.before else None
        b=delayed if self.before else None
        n=self.rank
        return tuple((prior.issue(n,op,witness=witness),support.issue(n,op),
                      typed.issue(n,op,prior=a),gate.issue(n,op,prior=a),
                      late.issue(n,op,prior=b)) for prior,support,typed,gate,late in self.cursors)

    def finish(self,status):
        if not self.skip:
            for k,group in enumerate(self.cursors):
                code=None if k and (self.i+13)%32<4 else status
                for item in group:
                    item.finish(code)
        self.before=self.skip
        self.rank+=1
        self.i+=1


def schedule():
    rng=random.Random(427)
    cells=list(product(range(2), range(2), (3,5), range(2)))
    rng.shuffle(cells)
    return [(*args,''.join(rng.sample('AT',2))) for args in cells]


def run(smoke):
    require(sys.version_info[:2]==(3,12))
    require(smoke or not any((HERE/f).exists() for f in ('seal427.json','results427.json')))
    source,table=fit()
    signature=digest([sorted((repr(k),m) for k,m in t.items()) for t in table])
    require(signature==json.loads((HERE/'seal369.json').read_bytes())['tables'])
    models,_,tables=train()
    gate=fit_gate(models)
    doc=json.loads((HERE/'burst426d.json').read_bytes())
    policy=digest(sorted(gate.keys))
    require(tables==doc['tables'] and policy==doc['gate'] and len(gate.keys)==12)
    model=Compatible(models['3/mode'],models['3/union'])
    rows=[]
    todo=[(0,0,3,1,'AT')] if smoke else schedule()
    normal=base.Service.run
    def fresh(self,level,change,seed,*args,**kwargs):
        require(42600000<=seed<=42710105)
        return normal(self,level,change,seed+1000000,*args,**kwargs)
    # Strictly local adapters so the sealed 426 collector remains unchanged.
    with patch.object(base,'Bank',Bank),patch.object(base.Service,'run',fresh):
        for i,(*args,order) in enumerate(todo):
            runs={who:base.measure(*args,(source,table) if who=='T' else None,smoke,models,
                         (model,gate)) for who in order}
            rows.append((*args,order,runs))
            print('Completed pair',i+1,flush=True)
    if not smoke:
        seal=commit(rows,dict(calibration=signature,tables=tables,policy=policy,
                    version=sys.version.split()[0]),'seal427.json')
    from score427 import score
    doc=score(rows,source,table,models,gate)
    if smoke:
        print('Technical check only')
        return
    require(digest(rows)==seal['observations'])
    with (HERE/'results427.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**doc),f,sort_keys=True,separators=(',',':'))
        f.write('\n')
    print('Scored',len(rows),flush=True)


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--smoke']))
    run(sys.argv[1]=='--smoke')
