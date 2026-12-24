"""Evaluate the frozen exported model without fitting, once per eligible r05 test cut."""
from pathlib import Path
import sys
import numpy as np
import fit121 as f
from phase_dual import GapModel
from verify114 import read,require,HERE,sha,stats

PIN='f50873ad8c7322440fc8fffbfa04ff7f95c89431bff7a5d4d98264e8161b7596'


def load():
    require(sha(HERE/'dual121_weights.json')==PIN,'weights')
    obj=read('dual121_weights')
    require(obj['files']==f.pins() and obj['source']==f.ARCHIVES['r05'][1],'training sources')
    return obj['models']


def report(folder):
    heads=load()
    x,y,counts=f.collect(folder,'test')
    out=dict(sha=PIN,eligible=counts,total=36*476*4,models={})
    for name in f.HEADS:
        model=GapModel(heads[name])
        probs=np.asarray([model.score(v[:model.columns].tolist(),'observed').probabilities for v in x])
        keep=probs.max(1)>=.8
        data=dict(n=len(x),unresolved_eligible=int((~keep).sum()))
        for j,label in enumerate(('request','use')):
            correct=(probs.argmax(1)==y[:,j])
            data[label]=dict(**f.stats(probs,y[:,j]),right80=int((correct&keep).sum()),
                            wrong80=int((~correct&keep).sum()))
        out['models'][name]=data
    return out


if __name__=='__main__':
    folder,*args=sys.argv[1:]
    result=report(Path(folder))
    stats.write('test121_result',result,args)
    print(result)
